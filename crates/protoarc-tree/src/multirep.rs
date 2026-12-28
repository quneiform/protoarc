// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit multi-representation (`MultiRep`) tracking with a storage-realizable, incrementally
//! persisted bipartite `CrepId <-> MrepId` link index.
//!
//! Algebraic model:
//! - **Canonical identity ([`CrepId`]):** `semantic kind + schema identity (CrepKind) + TreeHash`.
//!   Each node in a [`MultiRepArc`] shadow tree carries its own [`CrepKind`] so distinct nested
//!   message schemas with identical structural hashes never alias each other's representations.
//! - **Representation identity ([`MrepId`]):** `encoding + encoding parameters (RepId) + physical
//!   bytes identity (block_hash)`. Realized buffers are framed with a 4-byte `PARM` header on
//!   miss only (zero allocation on dedup hit), pass [`VerifyMode::FullScan`](crate::VerifyMode::FullScan),
//!   and return zero-copy `Bytes::slice(4..)` views.
//! - **Witness (`CrepId <-> MrepId`):** Bidirectional edges in a persistent COW [`OrderedProtoMap`]
//!   (`PA3B`) paired with an incremental `PA3B` GC pin tree (`MrepPinTree`) and per-block
//!   reference counts, enabling O(log N) unlinks, O(Δ log N) single-transaction commits via
//!   [`RepArena::stage_into_tx`], and cold queries via [`SnapshotRepIndex`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use bytes::Bytes;
use protoarc_rule::{
    AlgorithmId, FieldPath, FieldProof, HasherAlg, MapFieldAbsenceProof, MapKey, NodeKind,
    PathStep, RedactionMode, Sha256Alg, Subscript, TreeHash, UpdateWitness, WitnessNode,
};
use thiserror::Error;

use crate::diff::{EditOp, FieldDiff};
use crate::node::{ArcError, ColdRef, NodeRef, ProtoArc, ProtoNode};
use crate::ordered::{ColdOrderedView, OrderedMapView, OrderedProtoMap};
use crate::provider::{
    BorrowedBlock, CommitReceipt, ProviderError, PublishedManifest, SnapshotView, StorageProvider,
    SyncMode, WriteTransaction,
};
use crate::store::{DecodeOptions, StoreError, encode_node_block_with};
use crate::traits::{ProtoTree, ProvableTree, RootedTree, ValueView};
use crate::value::FieldValue;

/// 4-byte block magic prefixing realized physical `mrep` payloads in a [`StorageProvider`].
///
/// Prevents collision with `PA3*` / `PH3*` node magics during `verify_block_digest` while keeping
/// reads zero-copy via `Bytes::slice(4..)`.
pub const MREP_BLOCK_MAGIC: [u8; 4] = *b"PARM";

/// `PublishedManifest::format_tag` used when persisting a [`RepArena`] index into a
/// [`StorageProvider`].
pub const REP_INDEX_MANIFEST_TAG: &str = "protoarc-rep-index/1";

const DIR_CREP_TO_MREP: u8 = 0x01;
const DIR_MREP_TO_CREP: u8 = 0x02;

// ---------------------------------------------------------------------------
// Canonical Identity (`CrepKind`, `CrepId`) & Representation Identity (`RepId`, `MrepId`)
// ---------------------------------------------------------------------------

/// Which canonical equivalence class (`crep`) a `TreeHash` commits to.
///
/// Combines semantic kind with schema identity so two distinct nested schemas (or incompatible
/// schema revisions) with the same structural `TreeHash` stay strictly isolated.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CrepKind {
    /// Schema-typed Protobuf message identified by fully-qualified proto name and optional schema
    /// fingerprint (`schema_digest`).
    ProtoMessage {
        full_name: String,
        schema_digest: Option<TreeHash>,
    },
    /// Schemaless canonical JSON-in-Proto (`stdarc.json.Value`).
    JsonValue,
    /// Raw opaque bytes (`PA3C` chunk tree).
    OpaqueBytes,
    /// Caller-defined canonical equivalence class.
    Custom(String),
}

impl Default for CrepKind {
    fn default() -> Self {
        Self::Custom(String::from("protoarc"))
    }
}

impl CrepKind {
    /// Construct a [`CrepKind::ProtoMessage`] without an explicit schema fingerprint.
    pub fn proto_message(full_name: impl Into<String>) -> Self {
        Self::ProtoMessage {
            full_name: full_name.into(),
            schema_digest: None,
        }
    }

    /// Construct a [`CrepKind::ProtoMessage`] pinned to an explicit descriptor `schema_digest`.
    pub fn proto_message_with_schema(
        full_name: impl Into<String>,
        schema_digest: TreeHash,
    ) -> Self {
        Self::ProtoMessage {
            full_name: full_name.into(),
            schema_digest: Some(schema_digest),
        }
    }
}

/// Canonical identity pairing a [`CrepKind`] equivalence class with its structural [`TreeHash`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CrepId {
    pub kind: CrepKind,
    pub hash: TreeHash,
}

impl CrepId {
    pub fn new(kind: CrepKind, hash: TreeHash) -> Self {
        Self { kind, hash }
    }

    pub fn json_value(hash: TreeHash) -> Self {
        Self {
            kind: CrepKind::JsonValue,
            hash,
        }
    }

    pub fn proto_message(full_name: impl Into<String>, hash: TreeHash) -> Self {
        Self {
            kind: CrepKind::proto_message(full_name),
            hash,
        }
    }

    pub fn proto_message_with_schema(
        full_name: impl Into<String>,
        schema_digest: TreeHash,
        hash: TreeHash,
    ) -> Self {
        Self {
            kind: CrepKind::proto_message_with_schema(full_name, schema_digest),
            hash,
        }
    }

    pub fn opaque_bytes(hash: TreeHash) -> Self {
        Self {
            kind: CrepKind::OpaqueBytes,
            hash,
        }
    }
}

/// Explicit encoding parameters for a descriptor-guided ProtoJSON representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JsonRepParams {
    /// `true` = `.proto` snake_case field names; `false` = ProtoJSON lowerCamelCase `json_name`.
    pub use_proto_names: bool,
    /// `true` = quote 64-bit integers as strings (ProtoJSON spec); `false` = JSON numbers.
    pub emit_int64_as_strings: bool,
}

impl Default for JsonRepParams {
    fn default() -> Self {
        Self {
            use_proto_names: false,
            emit_int64_as_strings: true,
        }
    }
}

/// Identifier of a physical representation format + encoding parameters (`mrep`).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RepId {
    /// Canonical Protobuf binary wire encoding (`CanonicalScheme`).
    ProtoWire,
    /// Exact Protobuf binary wire encoding (`ExactScheme`, e.g. `qune.core.Exact`).
    ProtoWireExact,
    /// Exact original RFC 8259 JSON source slice as received (whitespace and key order intact).
    JsonRaw,
    /// Deterministic compact schemaless canonical JSON (`CrepKind::JsonValue`).
    JsonCanonical,
    /// Parameterized descriptor-guided ProtoJSON encoding.
    ProtoJson(JsonRepParams),
    /// Projected or redacted JSON under an explicit disclosure plane / mask digest.
    ProjectedJson {
        plane_digest: TreeHash,
        params: JsonRepParams,
    },
    /// Strict ASN.1 DER encoding.
    Der,
    /// Foreign memory / C ABI layout identified by target/ABI name (e.g. `"x86_64"`, `"be32"`).
    Layout(String),
    /// Caller-defined physical representation tag.
    Custom(String),
}

/// Content-addressed handle for a realized physical buffer (`mrep`).
///
/// `block_hash` is the SHA-256 digest of `MREP_BLOCK_MAGIC || payload_bytes`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MrepId {
    pub rep: RepId,
    pub block_hash: TreeHash,
}

impl MrepId {
    /// Compute the canonical `block_hash` for `payload` with zero heap allocation.
    pub fn block_hash_for_payload(payload: &[u8]) -> TreeHash {
        Sha256Alg::new().hash_parts(&[&MREP_BLOCK_MAGIC, payload])
    }

    /// Compute the canonical [`MrepId`] for `(rep, payload)` with zero heap allocation.
    pub fn id_for_payload(rep: RepId, payload: &[u8]) -> Self {
        Self {
            rep,
            block_hash: Self::block_hash_for_payload(payload),
        }
    }

    /// Compute the canonical [`MrepId`] and framed `PARM || payload` buffer for `(rep, payload)`.
    pub fn from_payload(rep: RepId, payload: &[u8]) -> (Self, Bytes) {
        let block_hash = Self::block_hash_for_payload(payload);
        let framed = frame_mrep_payload(payload);
        (Self { rep, block_hash }, framed)
    }
}

fn frame_mrep_payload(payload: &[u8]) -> Bytes {
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&MREP_BLOCK_MAGIC);
    framed.extend_from_slice(payload);
    Bytes::from(framed)
}

/// Errors returned by [`RepArena`] materializers or [`MultiRepArc`] updates.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum RepError {
    #[error("tree error: {0}")]
    Arc(#[from] ArcError),
    #[error("representation encoder failed for {rep:?}: {detail}")]
    Encode { rep: RepId, detail: String },
    #[error("no representation encoder registered for {0:?}")]
    MissingEncoder(RepId),
    #[error("cannot link un-interned representation `{0:?}`; call `intern_mrep` or `attach` first")]
    UninternedMrep(MrepId),
}

/// Runtime counters for a [`RepArena`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepArenaStats {
    pub hits: u64,
    pub misses: u64,
    pub inserts: u64,
    pub links: usize,
    pub mreps_resident: usize,
    pub bytes_resident: usize,
}

/// Prepared incremental representation-index update staged into an open [`WriteTransaction`].
///
/// Pass to [`RepArena::acknowledge_staged`] ONLY AFTER [`WriteTransaction::commit`] succeeds.
/// If the transaction aborts or returns an error, dropping this plan leaves `RepArena`'s dirty
/// tracking unchanged so the next commit retries cleanly.
#[derive(Clone, Debug)]
pub struct RepIndexStagePlan {
    pub manifest_name: String,
    pub generation: u64,
    pub index_root: TreeHash,
    pub pin_tree_root: TreeHash,
    /// Number of newly written `PARM` buffers staged in this transaction.
    pub mreps_staged: usize,
    /// Total live distinct `mrep` buffers pinned by `pin_tree_root`.
    pub mreps_total_live: usize,
    staged_hashes: Vec<TreeHash>,
}

/// Receipt returned when committing a [`RepArena`] bipartite index via [`RepArena::commit_to_provider`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepIndexCommitReceipt {
    /// Canonical `PA3B` root of the committed bipartite [`OrderedProtoMap`] index.
    pub index_root: TreeHash,
    /// Canonical `PA3B` root of the incremental `MrepPinTree` pinning all live `PARM` blocks.
    pub pin_tree_root: TreeHash,
    /// Number of newly staged `PARM` blocks written in this commit (`O(Δ)` on incremental commits).
    pub mreps_staged: usize,
    /// Total number of live `mrep` buffers pinned by the manifest.
    pub mreps_pinned: usize,
    /// Underlying provider commit receipt.
    pub commit: CommitReceipt,
}

/// Function encoding a hot [`ProtoNode`] into a specific physical representation.
pub type RepEncoderFn = Arc<dyn Fn(&ProtoNode) -> Result<Bytes, RepError> + Send + Sync>;

// ---------------------------------------------------------------------------
// Persistent COW 16-Way Nibble-Radix `MrepPinTree` (`PA3B` GC Pinning in O(log N))
// ---------------------------------------------------------------------------

const PIN_FIELD_PREFIX: u32 = 1;
const PIN_FIELD_TARGET: u32 = 2;
const PIN_FIELD_CHILD_BASE: u32 = 16;

#[derive(Debug)]
struct PinNode {
    prefix: Vec<u8>,
    target: Option<TreeHash>,
    children: [Option<Arc<PinNode>>; 16],
    hash_cache: OnceLock<TreeHash>,
}

impl Clone for PinNode {
    fn clone(&self) -> Self {
        Self {
            prefix: self.prefix.clone(),
            target: self.target,
            children: self.children.clone(),
            hash_cache: OnceLock::new(),
        }
    }
}

impl PinNode {
    fn leaf(prefix: Vec<u8>, target: TreeHash) -> Self {
        Self {
            prefix,
            target: Some(target),
            children: std::array::from_fn(|_| None),
            hash_cache: OnceLock::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.target.is_none() && self.children.iter().all(Option::is_none)
    }

    fn child_count(&self) -> usize {
        self.children.iter().filter(|c| c.is_some()).count()
    }
}

/// Persistent COW 16-way nibble-radix `PA3B` tree holding `NodeRef::Cold(mrep_block_hash)` leaves
/// so `StorageProvider::reclaim_unreachable` traces all live `PARM` blocks in O(log_16 N) dirty
/// block writes per commit while keeping `PublishedManifest::pinned_roots` constant size (`2`).
#[derive(Clone, Debug, Default)]
struct MrepPinTree {
    root: Option<Arc<PinNode>>,
}

impl MrepPinTree {
    fn new() -> Self {
        Self { root: None }
    }

    fn insert(&self, hash: TreeHash) -> Self {
        let nibs = hash_to_nibbles(hash);
        let next = match &self.root {
            None => Arc::new(PinNode::leaf(nibs.to_vec(), hash)),
            Some(r) => pin_insert(r, &nibs, hash),
        };
        Self { root: Some(next) }
    }

    fn remove(&self, hash: TreeHash) -> Self {
        let nibs = hash_to_nibbles(hash);
        let next = self.root.as_ref().and_then(|r| pin_remove(r, &nibs));
        Self { root: next }
    }

    fn dehydrate_into_tx<R, Tx>(
        &self,
        alg: &Sha256Alg,
        reader: &R,
        tx: &mut Tx,
    ) -> Result<TreeHash, StoreError>
    where
        R: SnapshotView + ?Sized,
        Tx: WriteTransaction + ?Sized,
    {
        let Some(root) = &self.root else {
            let empty = ProtoNode::new_with_kind(
                NodeKind::Bucket,
                RedactionMode::None,
                BTreeMap::new(),
                Vec::new(),
            );
            let h = empty
                .hash_for(alg)
                .map_err(|e| -> StoreError { Box::new(e) })?;
            if !reader.contains(&h)? {
                let bytes = encode_node_block_with(alg, &empty)
                    .map_err(|e| -> StoreError { Box::new(e) })?;
                tx.put_block(BorrowedBlock::new(h, &bytes))?;
            }
            return Ok(h);
        };
        dehydrate_pin_node(root, alg, reader, tx)
    }
}

fn hash_to_nibbles(h: TreeHash) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (i, &b) in h.as_bytes().iter().enumerate() {
        out[i * 2] = b >> 4;
        out[i * 2 + 1] = b & 0x0f;
    }
    out
}

fn pack_pin_nibbles(nibs: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + nibs.len().div_ceil(2));
    let len = nibs.len() as u16;
    out.push((len >> 8) as u8);
    out.push((len & 0xff) as u8);
    let mut i = 0;
    while i < nibs.len() {
        let hi = nibs[i] << 4;
        let lo = if i + 1 < nibs.len() { nibs[i + 1] } else { 0 };
        out.push(hi | lo);
        i += 2;
    }
    out
}

fn pin_insert(node: &Arc<PinNode>, key: &[u8], hash: TreeHash) -> Arc<PinNode> {
    let cpl = node
        .prefix
        .iter()
        .zip(key.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if cpl < node.prefix.len() {
        let mut parent = PinNode {
            prefix: node.prefix[..cpl].to_vec(),
            target: None,
            children: std::array::from_fn(|_| None),
            hash_cache: OnceLock::new(),
        };
        let old_nib = node.prefix[cpl];
        let mut shifted = (**node).clone();
        shifted.prefix = node.prefix[cpl + 1..].to_vec();
        parent.children[old_nib as usize] = Some(Arc::new(shifted));
        if cpl == key.len() {
            parent.target = Some(hash);
        } else {
            let new_nib = key[cpl];
            parent.children[new_nib as usize] =
                Some(Arc::new(PinNode::leaf(key[cpl + 1..].to_vec(), hash)));
        }
        return Arc::new(parent);
    }
    if cpl == key.len() {
        if node.target == Some(hash) {
            return Arc::clone(node);
        }
        let mut next = (**node).clone();
        next.target = Some(hash);
        return Arc::new(next);
    }
    let nib = key[cpl] as usize;
    let rem = &key[cpl + 1..];
    let updated_child = match &node.children[nib] {
        None => Arc::new(PinNode::leaf(rem.to_vec(), hash)),
        Some(child) => {
            let nc = pin_insert(child, rem, hash);
            if Arc::ptr_eq(&nc, child) {
                return Arc::clone(node);
            }
            nc
        }
    };
    let mut next = (**node).clone();
    next.children[nib] = Some(updated_child);
    Arc::new(next)
}

fn pin_remove(node: &Arc<PinNode>, key: &[u8]) -> Option<Arc<PinNode>> {
    if !key.starts_with(&node.prefix) {
        return Some(Arc::clone(node));
    }
    let rem = &key[node.prefix.len()..];
    let mut next = (**node).clone();
    if rem.is_empty() {
        if next.target.is_none() {
            return Some(Arc::clone(node));
        }
        next.target = None;
    } else {
        let nib = rem[0] as usize;
        let child = next.children[nib].as_ref()?;
        let updated = pin_remove(child, &rem[1..]);
        if let Some(ref u) = updated
            && Arc::ptr_eq(u, child)
        {
            return Some(Arc::clone(node));
        }
        next.children[nib] = updated;
    }
    if next.is_empty() {
        return None;
    }
    if next.target.is_none() && next.child_count() == 1 {
        let (only_nib, only_child) = next
            .children
            .iter()
            .enumerate()
            .find_map(|(i, c)| c.as_ref().map(|c| (i as u8, Arc::clone(c))))
            .unwrap();
        let mut merged = (*only_child).clone();
        let mut combined = next.prefix;
        combined.push(only_nib);
        combined.extend_from_slice(&merged.prefix);
        merged.prefix = combined;
        return Some(Arc::new(merged));
    }
    Some(Arc::new(next))
}

fn dehydrate_pin_node<R, Tx>(
    node: &PinNode,
    alg: &Sha256Alg,
    reader: &R,
    tx: &mut Tx,
) -> Result<TreeHash, StoreError>
where
    R: SnapshotView + ?Sized,
    Tx: WriteTransaction + ?Sized,
{
    if let Some(&cached) = node.hash_cache.get()
        && reader.contains(&cached)?
    {
        return Ok(cached);
    }

    let mut fields = BTreeMap::new();
    if !node.prefix.is_empty() {
        fields.insert(
            PIN_FIELD_PREFIX,
            FieldValue::Bytes(Bytes::from(pack_pin_nibbles(&node.prefix))),
        );
    }
    if let Some(target) = node.target {
        fields.insert(
            PIN_FIELD_TARGET,
            FieldValue::Message(NodeRef::Cold(ColdRef::single(target))),
        );
    }
    for (nib, child_opt) in node.children.iter().enumerate() {
        if let Some(child) = child_opt {
            let ch = dehydrate_pin_node(child, alg, reader, tx)?;
            fields.insert(
                PIN_FIELD_CHILD_BASE + nib as u32,
                FieldValue::Message(NodeRef::Cold(ColdRef::single(ch))),
            );
        }
    }

    let proto_node =
        ProtoNode::new_with_kind(NodeKind::Bucket, RedactionMode::None, fields, Vec::new());
    let h = proto_node
        .hash_for(alg)
        .map_err(|e| -> StoreError { Box::new(e) })?;
    let _ = node.hash_cache.set(h);
    if !reader.contains(&h)? {
        let bytes =
            encode_node_block_with(alg, &proto_node).map_err(|e| -> StoreError { Box::new(e) })?;
        tx.put_block(BorrowedBlock::new(h, &bytes))?;
    }
    Ok(h)
}

// ---------------------------------------------------------------------------
// Storage-Realizable Bipartite `RepArena` and Cold `SnapshotRepIndex`
// ---------------------------------------------------------------------------

struct RepArenaInner {
    /// Framed `PARM || raw_bytes` payloads keyed by `MrepId::block_hash`.
    /// Stored once regardless of how many `CrepId`s link to the buffer.
    mreps: HashMap<TreeHash, Bytes>,
    /// Hot O(1) forward cache `(CrepId -> [(RepId, block_hash)])` mirroring `index` so repeated
    /// `RepArena::get` probes run in ~50 ns with zero heap allocation while `OrderedProtoMap`
    /// remains the canonical persistent storage representation.
    fast_fwd: HashMap<CrepId, Vec<(RepId, TreeHash)>>,
    /// Per-block link reference counts so `unlink` runs in O(log N) instead of scanning the index.
    block_refcounts: HashMap<TreeHash, usize>,
    /// Newly added `mrep` block hashes not yet acknowledged by durable persistence.
    dirty_mreps: BTreeSet<TreeHash>,
    /// Canonical persistent COW bipartite link index (`0x01`: crep->mrep, `0x02`: mrep->crep).
    index: OrderedProtoMap,
    /// Persistent COW `PA3B` pin tree anchoring all live `PARM` blocks for O(log N) GC pinning.
    pin_tree: MrepPinTree,
    /// Total live forward links (`O(1)` stats).
    link_count: usize,
    /// Monotonic manifest generation counter per manifest name.
    generations: BTreeMap<String, u64>,
}

impl Default for RepArenaInner {
    fn default() -> Self {
        Self {
            mreps: HashMap::new(),
            fast_fwd: HashMap::new(),
            block_refcounts: HashMap::new(),
            dirty_mreps: BTreeSet::new(),
            index: OrderedProtoMap::new(),
            pin_tree: MrepPinTree::new(),
            link_count: 0,
            generations: BTreeMap::new(),
        }
    }
}

/// Shared, storage-realizable bipartite arena linking canonical identities ([`CrepId`]) and
/// realized physical buffers ([`MrepId`]).
pub struct RepArena {
    inner: RwLock<RepArenaInner>,
    encoders: RwLock<BTreeMap<(CrepKind, RepId), RepEncoderFn>>,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
}

impl std::fmt::Debug for RepArena {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepArena")
            .field("stats", &self.stats())
            .finish()
    }
}

impl Default for RepArena {
    fn default() -> Self {
        Self::new()
    }
}

impl RepArena {
    /// Create an empty in-memory [`RepArena`].
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(RepArenaInner::default()),
            encoders: RwLock::new(BTreeMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
        }
    }

    /// Intern a realized physical buffer once under `rep` and return its content-addressed
    /// [`MrepId`].
    ///
    /// Checks identity (`SHA-256(PARM || bytes)`) before allocating or copying the framed buffer,
    /// so re-interning an existing buffer performs zero heap allocations.
    pub fn intern_mrep(&self, rep: RepId, bytes: Bytes) -> MrepId {
        let block_hash = MrepId::block_hash_for_payload(&bytes);
        // Fast read-lock dedup hit path: zero allocations, zero write-lock contention.
        {
            let guard = self.inner.read().expect("RepArena lock poisoned");
            if guard.mreps.contains_key(&block_hash) {
                return MrepId { rep, block_hash };
            }
        }
        let mut guard = self.inner.write().expect("RepArena lock poisoned");
        if let std::collections::hash_map::Entry::Vacant(v) = guard.mreps.entry(block_hash) {
            v.insert(frame_mrep_payload(&bytes));
            guard.dirty_mreps.insert(block_hash);
            self.inserts.fetch_add(1, Ordering::Relaxed);
        }
        MrepId { rep, block_hash }
    }

    /// Explicitly link an already-interned realized buffer `mrep` to canonical identity `crep`
    /// (inserting both forward `crep -> mrep` and reverse `mrep -> crep` index entries and
    /// updating O(1) per-block reference counts and the incremental GC pin tree).
    ///
    /// Ignores un-interned `mrep`s rather than writing dangling edges; use [`Self::try_link`] if
    /// you want an explicit error on un-interned handles, or [`Self::attach`] to intern and link.
    pub fn link(&self, crep: CrepId, mrep: MrepId) {
        let _ = self.link_if_absent(crep, mrep);
    }

    /// Link `mrep` to `crep` if not already linked, returning `Err(RepError::UninternedMrep)` if
    /// `mrep.block_hash` has not been interned into this arena via [`Self::intern_mrep`].
    pub fn try_link(&self, crep: CrepId, mrep: MrepId) -> Result<bool, RepError> {
        let fwd = encode_fwd_link_key(&crep, &mrep);
        let rev = encode_rev_link_key(&mrep, &crep);
        let mut guard = self.inner.write().expect("RepArena lock poisoned");
        if !guard.mreps.contains_key(&mrep.block_hash) {
            return Err(RepError::UninternedMrep(mrep));
        }
        if guard.index.get(&fwd).ok().flatten().is_some() {
            return Ok(false);
        }
        guard.index = guard.index.insert(&fwd, Bytes::new());
        guard.index = guard.index.insert(&rev, Bytes::new());
        guard
            .fast_fwd
            .entry(crep)
            .or_default()
            .push((mrep.rep, mrep.block_hash));
        guard.link_count += 1;

        let was_zero = {
            let rc = guard.block_refcounts.entry(mrep.block_hash).or_insert(0);
            let zero = *rc == 0;
            *rc += 1;
            zero
        };
        if was_zero {
            guard.pin_tree = guard.pin_tree.insert(mrep.block_hash);
            guard.dirty_mreps.insert(mrep.block_hash);
        }
        Ok(true)
    }

    /// Link an already-interned `mrep` to `crep` if not already linked, returning `true` if a new
    /// link was inserted or `false` if already linked or if `mrep` was not interned.
    pub fn link_if_absent(&self, crep: CrepId, mrep: MrepId) -> bool {
        self.try_link(crep, mrep).unwrap_or(false)
    }

    /// Remove the link between `crep` and `mrep` in O(log N) using per-block reference counts.
    ///
    /// When `mrep.block_hash`'s reference count reaches zero, its cached buffer is evicted and
    /// removed from the GC pin tree so the next commit + `reclaim_unreachable` reclaims it.
    pub fn unlink(&self, crep: &CrepId, mrep: &MrepId) -> bool {
        let fwd = encode_fwd_link_key(crep, mrep);
        let rev = encode_rev_link_key(mrep, crep);
        let mut guard = self.inner.write().expect("RepArena lock poisoned");
        if guard.index.get(&fwd).ok().flatten().is_none() {
            return false;
        }
        guard.index = guard.index.remove(&fwd);
        guard.index = guard.index.remove(&rev);
        if let Some(entries) = guard.fast_fwd.get_mut(crep) {
            entries.retain(|(r, h)| !(*r == mrep.rep && *h == mrep.block_hash));
            if entries.is_empty() {
                guard.fast_fwd.remove(crep);
            }
        }
        guard.link_count = guard.link_count.saturating_sub(1);

        let drop_block = match guard.block_refcounts.get_mut(&mrep.block_hash) {
            Some(rc) if *rc > 1 => {
                *rc -= 1;
                false
            }
            Some(_) => true,
            None => false,
        };
        if drop_block {
            guard.block_refcounts.remove(&mrep.block_hash);
            guard.mreps.remove(&mrep.block_hash);
            guard.dirty_mreps.remove(&mrep.block_hash);
            guard.pin_tree = guard.pin_tree.remove(mrep.block_hash);
        }
        true
    }

    /// Convenience: intern `(rep, bytes)` once and link it to `crep`, returning its [`MrepId`].
    pub fn attach(&self, crep: CrepId, rep: RepId, bytes: Bytes) -> MrepId {
        let mrep = self.intern_mrep(rep, bytes);
        self.link(crep, mrep.clone());
        mrep
    }

    /// Retrieve the zero-copy payload bytes for an interned [`MrepId`].
    pub fn bytes_for_mrep(&self, mrep: &MrepId) -> Option<Bytes> {
        let guard = self.inner.read().expect("RepArena lock poisoned");
        guard
            .mreps
            .get(&mrep.block_hash)
            .and_then(unwrap_mrep_frame)
    }

    /// Look up the first resident representation of format `rep` linked to `crep` in O(1) with
    /// zero heap allocation.
    pub fn get(&self, crep: &CrepId, rep: &RepId) -> Option<Bytes> {
        let guard = self.inner.read().expect("RepArena lock poisoned");
        let found = guard.fast_fwd.get(crep).and_then(|entries| {
            entries.iter().find_map(|(r, block_hash)| {
                (r == rep)
                    .then(|| guard.mreps.get(block_hash).and_then(unwrap_mrep_frame))
                    .flatten()
            })
        });
        match found {
            Some(b) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(b)
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Forward lookup: return every realized `(MrepId, Bytes)` linked to `crep`.
    pub fn mreps_for_crep(&self, crep: &CrepId) -> Vec<(MrepId, Bytes)> {
        let prefix = encode_fwd_crep_prefix(crep);
        let guard = self.inner.read().expect("RepArena lock poisoned");
        let Ok(rows) = guard.index.prefix(&prefix) else {
            return Vec::new();
        };
        rows.into_iter()
            .filter_map(|(k, _)| {
                let (_, mrep) = decode_fwd_link_key(&k)?;
                let bytes = guard
                    .mreps
                    .get(&mrep.block_hash)
                    .and_then(unwrap_mrep_frame)?;
                Some((mrep, bytes))
            })
            .collect()
    }

    /// Forward lookup filtered to a specific [`RepId`].
    pub fn mreps_for_crep_with_rep(&self, crep: &CrepId, rep: &RepId) -> Vec<(MrepId, Bytes)> {
        let prefix = encode_fwd_crep_rep_prefix(crep, rep);
        let guard = self.inner.read().expect("RepArena lock poisoned");
        let Ok(rows) = guard.index.prefix(&prefix) else {
            return Vec::new();
        };
        rows.into_iter()
            .filter_map(|(k, _)| {
                let (_, mrep) = decode_fwd_link_key(&k)?;
                let bytes = guard
                    .mreps
                    .get(&mrep.block_hash)
                    .and_then(unwrap_mrep_frame)?;
                Some((mrep, bytes))
            })
            .collect()
    }

    /// Reverse lookup: return every [`CrepId`] currently linked to realized buffer `mrep`.
    pub fn creps_for_mrep(&self, mrep: &MrepId) -> Vec<CrepId> {
        let prefix = encode_rev_mrep_prefix(mrep);
        let guard = self.inner.read().expect("RepArena lock poisoned");
        let Ok(rows) = guard.index.prefix(&prefix) else {
            return Vec::new();
        };
        rows.into_iter()
            .filter_map(|(k, _)| decode_rev_link_key(&k).map(|(_, crep)| crep))
            .collect()
    }

    /// 1-hop witnessed cross-crep lookup: return every `(target_crep, witness_mrep)` pair where
    /// `target_crep.kind == *target_kind` and `witness_mrep` is explicitly linked to both `crep`
    /// and `target_crep`.
    pub fn witnessed_creps(&self, crep: &CrepId, target_kind: &CrepKind) -> Vec<(CrepId, MrepId)> {
        let fwd_prefix = encode_fwd_crep_prefix(crep);
        let guard = self.inner.read().expect("RepArena lock poisoned");
        let Ok(fwd_rows) = guard.index.prefix(&fwd_prefix) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (k, _) in fwd_rows {
            let Some((_, mrep)) = decode_fwd_link_key(&k) else {
                continue;
            };
            let rev_prefix = encode_rev_mrep_kind_prefix(&mrep, target_kind);
            if let Ok(rev_rows) = guard.index.prefix(&rev_prefix) {
                for (rk, _) in rev_rows {
                    if let Some((_, target_crep)) = decode_rev_link_key(&rk) {
                        out.push((target_crep, mrep.clone()));
                    }
                }
            }
        }
        out
    }

    /// Convenience map returning one representative `Bytes` per [`RepId`] linked to `crep`.
    pub fn reps_for(&self, crep: &CrepId) -> BTreeMap<RepId, Bytes> {
        let mut out = BTreeMap::new();
        for (mrep, bytes) in self.mreps_for_crep(crep) {
            out.entry(mrep.rep).or_insert(bytes);
        }
        out
    }

    /// Capture an O(1) persistent copy-on-write snapshot of the underlying bipartite
    /// [`OrderedProtoMap`] link index.
    pub fn index_snapshot(&self) -> OrderedProtoMap {
        self.inner
            .read()
            .expect("RepArena lock poisoned")
            .index
            .clone()
    }

    /// Stage incremental representation-index updates (dirty `PA3B` index nodes, dirty `PA3B` GC
    /// pin-tree nodes, dirty `PARM` buffers, and the `PublishedManifest`) into an existing caller
    /// [`WriteTransaction`] so a Frontier Cut and its representation index commit atomically.
    ///
    /// Does NOT advance `RepArena`'s committed cursor or clear `dirty_mreps`; call
    /// [`Self::acknowledge_staged`] ONLY AFTER `tx.commit(...)` returns `Ok`.
    pub fn stage_into_tx<R, Tx>(
        &self,
        reader: &R,
        tx: &mut Tx,
        manifest_name: &str,
    ) -> Result<RepIndexStagePlan, StoreError>
    where
        R: SnapshotView + ?Sized,
        Tx: WriteTransaction + ?Sized,
    {
        let sha = Sha256Alg::new();
        let existing_manifest = reader.get_manifest(manifest_name)?;
        let is_bootstrap = existing_manifest.is_none();

        let (index_clone, pin_clone, candidate_mreps, mreps_total_live, next_gen) = {
            let guard = self.inner.read().expect("RepArena lock poisoned");
            let base_gen = existing_manifest
                .as_ref()
                .map(|m| m.generation)
                .unwrap_or(0)
                .max(guard.generations.get(manifest_name).copied().unwrap_or(0));

            // On bootstrap (first commit to this provider/manifest), stage all live linked mreps
            // absent from `reader`; on every incremental commit, inspect ONLY `dirty_mreps` (O(Δ)).
            let candidates: Vec<(TreeHash, Bytes)> = if is_bootstrap {
                guard
                    .block_refcounts
                    .keys()
                    .filter_map(|h| guard.mreps.get(h).cloned().map(|b| (*h, b)))
                    .collect()
            } else {
                guard
                    .dirty_mreps
                    .iter()
                    .filter(|h| guard.block_refcounts.contains_key(*h))
                    .filter_map(|h| guard.mreps.get(h).cloned().map(|b| (*h, b)))
                    .collect()
            };
            (
                guard.index.clone(),
                guard.pin_tree.clone(),
                candidates,
                guard.block_refcounts.len(),
                base_gen + 1,
            )
        };

        let index_root = index_clone
            .dehydrate_into_tx(&sha, reader, tx)
            .map_err(|e| -> StoreError { Box::new(e) })?;
        let pin_tree_root = pin_clone.dehydrate_into_tx(&sha, reader, tx)?;

        let mut staged_hashes = Vec::with_capacity(candidate_mreps.len());
        let mut mreps_staged = 0usize;
        for (hash, framed) in &candidate_mreps {
            if !reader.contains(hash)? {
                tx.put_block(BorrowedBlock::new(*hash, framed.as_ref()))?;
                mreps_staged += 1;
            }
            staged_hashes.push(*hash);
        }

        // O(1) constant-size manifest: `[index_root, pin_tree_root]` traces every live `PARM`
        // block through `MrepPinTree` without enumerating all live hashes in `PAM1`.
        let manifest = PublishedManifest::new(
            next_gen,
            REP_INDEX_MANIFEST_TAG,
            vec![index_root, pin_tree_root],
            Bytes::new(),
        );
        tx.publish_manifest(manifest_name, &manifest)?;

        Ok(RepIndexStagePlan {
            manifest_name: manifest_name.to_owned(),
            generation: next_gen,
            index_root,
            pin_tree_root,
            mreps_staged,
            mreps_total_live,
            staged_hashes,
        })
    }

    /// Acknowledge a [`RepIndexStagePlan`] after the enclosing [`WriteTransaction::commit`]
    /// succeeded, clearing staged entries from `dirty_mreps` and advancing the generation counter.
    pub fn acknowledge_staged(&self, plan: &RepIndexStagePlan) {
        let mut guard = self.inner.write().expect("RepArena lock poisoned");
        let entry = guard
            .generations
            .entry(plan.manifest_name.clone())
            .or_insert(0);
        if plan.generation > *entry {
            *entry = plan.generation;
        }
        for h in &plan.staged_hashes {
            guard.dirty_mreps.remove(h);
        }
    }

    /// Incrementally commit the bipartite index and newly added `mrep` buffers in one transaction.
    pub fn commit_to_provider<P: StorageProvider>(
        &self,
        provider: &P,
        manifest_name: &str,
        sync: SyncMode,
    ) -> Result<RepIndexCommitReceipt, StoreError> {
        let snap = provider.snapshot()?;
        let mut tx = provider.begin_write()?;
        let plan = self.stage_into_tx(&snap, &mut tx, manifest_name)?;
        let commit = tx.commit(sync)?;
        self.acknowledge_staged(&plan);
        Ok(RepIndexCommitReceipt {
            index_root: plan.index_root,
            pin_tree_root: plan.pin_tree_root,
            mreps_staged: plan.mreps_staged,
            mreps_pinned: plan.mreps_total_live,
            commit,
        })
    }

    /// Reconstruct a hot [`RepArena`] from a manifest previously written with
    /// [`Self::stage_into_tx`] or [`Self::commit_to_provider`].
    pub fn load_from_snapshot<S: SnapshotView>(
        snapshot: &S,
        manifest_name: &str,
    ) -> Result<Self, StoreError> {
        let view = SnapshotRepIndex::open(snapshot, manifest_name)?;
        let sha = Sha256Alg::new();
        let cold = ColdOrderedView::new(
            view.index_root(),
            &sha,
            snapshot,
            DecodeOptions::untrusted(),
        );

        let mut index = OrderedProtoMap::new();
        let mut mreps = HashMap::new();
        let mut fast_fwd: HashMap<CrepId, Vec<(RepId, TreeHash)>> = HashMap::new();
        let mut block_refcounts: HashMap<TreeHash, usize> = HashMap::new();
        let mut pin_tree = MrepPinTree::new();
        let mut link_count = 0usize;

        for (k, v) in cold
            .range(std::ops::Bound::Unbounded, std::ops::Bound::Unbounded)
            .map_err(|e| -> StoreError { Box::new(e) })?
        {
            if k.first() == Some(&DIR_CREP_TO_MREP) {
                link_count += 1;
                if let Some((crep, mrep)) = decode_fwd_link_key(&k) {
                    fast_fwd
                        .entry(crep)
                        .or_default()
                        .push((mrep.rep, mrep.block_hash));
                }
            } else if k.first() == Some(&DIR_MREP_TO_CREP)
                && let Some((mrep, _)) = decode_rev_link_key(&k)
            {
                let rc = block_refcounts.entry(mrep.block_hash).or_insert(0);
                if *rc == 0 {
                    let framed = snapshot.get(&mrep.block_hash)?.ok_or_else(|| {
                        Box::new(ProviderError::CorruptBlock {
                            hash: mrep.block_hash,
                            reason: "referenced mrep block missing from snapshot".into(),
                        }) as StoreError
                    })?;
                    verify_mrep_frame(mrep.block_hash, &framed)?;
                    pin_tree = pin_tree.insert(mrep.block_hash);
                    mreps.insert(mrep.block_hash, framed);
                }
                *rc += 1;
            }
            index = index.insert(&k, v);
        }

        let mut generations = BTreeMap::new();
        generations.insert(manifest_name.to_owned(), view.generation());

        Ok(Self {
            inner: RwLock::new(RepArenaInner {
                mreps,
                fast_fwd,
                block_refcounts,
                dirty_mreps: BTreeSet::new(),
                index,
                pin_tree,
                link_count,
                generations,
            }),
            encoders: RwLock::new(BTreeMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
        })
    }

    /// Register an encoder able to materialize `rep` from a hot [`ProtoNode`] of canonical class
    /// `kind`.
    pub fn register_encoder(&self, kind: CrepKind, rep: RepId, encoder: RepEncoderFn) {
        let mut guard = self
            .encoders
            .write()
            .expect("RepArena encoder lock poisoned");
        guard.insert((kind, rep), encoder);
    }

    /// Return cached `rep` for `node` under canonical class `kind`, or materialize and cache it
    /// using the registered encoder.
    pub fn get_or_materialize(
        &self,
        kind: &CrepKind,
        node: &ProtoNode,
        rep: &RepId,
    ) -> Result<Bytes, RepError> {
        let crep = CrepId::new(kind.clone(), node.try_tree_hash()?);
        if let Some(existing) = self.get(&crep, rep) {
            return Ok(existing);
        }
        let encoder = {
            let guard = self
                .encoders
                .read()
                .expect("RepArena encoder lock poisoned");
            guard.get(&(kind.clone(), rep.clone())).cloned()
        }
        .ok_or_else(|| RepError::MissingEncoder(rep.clone()))?;
        let encoded = encoder(node)?;
        self.attach(crep, rep.clone(), encoded.clone());
        Ok(encoded)
    }

    /// Materialize every demanded representation in `demand` for `node` under `kind`.
    pub fn sync_demanded(
        &self,
        kind: &CrepKind,
        node: &ProtoNode,
        demand: &RepDemand,
    ) -> Result<BTreeMap<RepId, Bytes>, RepError> {
        let mut out = BTreeMap::new();
        for rep in demand.demanded() {
            let bytes = self.get_or_materialize(kind, node, rep)?;
            out.insert(rep.clone(), bytes);
        }
        Ok(out)
    }

    /// Snapshot current arena statistics in O(1) for link count.
    pub fn stats(&self) -> RepArenaStats {
        let guard = self.inner.read().expect("RepArena lock poisoned");
        let bytes_resident = guard
            .mreps
            .values()
            .map(|b| b.len().saturating_sub(4))
            .sum();
        RepArenaStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            links: guard.link_count,
            mreps_resident: guard.mreps.len(),
            bytes_resident,
        }
    }
}

/// Cold, storage-backed read view over a committed bipartite [`RepArena`] index inside any pinned
/// [`SnapshotView`].
pub struct SnapshotRepIndex<'a, S: SnapshotView + ?Sized> {
    snapshot: &'a S,
    index_root: TreeHash,
    pin_tree_root: Option<TreeHash>,
    generation: u64,
    alg: Sha256Alg,
}

impl<'a, S: SnapshotView + ?Sized> SnapshotRepIndex<'a, S> {
    /// Open a committed representation index manifest from `snapshot`.
    pub fn open(snapshot: &'a S, manifest_name: &str) -> Result<Self, StoreError> {
        let manifest = snapshot.get_manifest(manifest_name)?.ok_or_else(|| {
            Box::new(ProviderError::CorruptManifestStore(format!(
                "rep index manifest `{manifest_name}` not found"
            ))) as StoreError
        })?;
        if manifest.format_tag != REP_INDEX_MANIFEST_TAG {
            return Err(Box::new(ProviderError::CorruptManifestStore(format!(
                "unexpected rep index manifest format_tag `{}`",
                manifest.format_tag
            ))));
        }
        let Some(&index_root) = manifest.pinned_roots.first() else {
            return Err(Box::new(ProviderError::CorruptManifestStore(
                "rep index manifest missing index_root".into(),
            )));
        };
        Ok(Self {
            snapshot,
            index_root,
            pin_tree_root: manifest.pinned_roots.get(1).copied(),
            generation: manifest.generation,
            alg: Sha256Alg::new(),
        })
    }

    pub fn index_root(&self) -> TreeHash {
        self.index_root
    }

    pub fn pin_tree_root(&self) -> Option<TreeHash> {
        self.pin_tree_root
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn cold_view(&self) -> ColdOrderedView<'_, S> {
        ColdOrderedView::new(
            self.index_root,
            &self.alg,
            self.snapshot,
            DecodeOptions::untrusted(),
        )
    }

    /// Fetch and digest-verify zero-copy payload bytes for `mrep` directly from the underlying
    /// [`SnapshotView`], failing closed on bad `PARM` framing or digest mismatch.
    pub fn bytes_for_mrep(&self, mrep: &MrepId) -> Result<Option<Bytes>, StoreError> {
        let Some(framed) = self.snapshot.get(&mrep.block_hash)? else {
            return Ok(None);
        };
        let payload = verify_mrep_frame(mrep.block_hash, &framed)?;
        Ok(Some(payload))
    }

    /// Cold forward lookup: every `(MrepId, Bytes)` linked to `crep`.
    pub fn mreps_for_crep(&self, crep: &CrepId) -> Result<Vec<(MrepId, Bytes)>, StoreError> {
        let prefix = encode_fwd_crep_prefix(crep);
        let rows = self
            .cold_view()
            .prefix(&prefix)
            .map_err(|e| -> StoreError { Box::new(e) })?;
        let mut out = Vec::new();
        for (k, _) in rows {
            if let Some((_, mrep)) = decode_fwd_link_key(&k)
                && let Some(bytes) = self.bytes_for_mrep(&mrep)?
            {
                out.push((mrep, bytes));
            }
        }
        Ok(out)
    }

    /// Cold reverse lookup: every [`CrepId`] linked to realized buffer `mrep`.
    pub fn creps_for_mrep(&self, mrep: &MrepId) -> Result<Vec<CrepId>, StoreError> {
        let prefix = encode_rev_mrep_prefix(mrep);
        let rows = self
            .cold_view()
            .prefix(&prefix)
            .map_err(|e| -> StoreError { Box::new(e) })?;
        Ok(rows
            .into_iter()
            .filter_map(|(k, _)| decode_rev_link_key(&k).map(|(_, crep)| crep))
            .collect())
    }

    /// Cold 1-hop witnessed cross-crep lookup.
    pub fn witnessed_creps(
        &self,
        crep: &CrepId,
        target_kind: &CrepKind,
    ) -> Result<Vec<(CrepId, MrepId)>, StoreError> {
        let cold = self.cold_view();
        let fwd_rows = cold
            .prefix(&encode_fwd_crep_prefix(crep))
            .map_err(|e| -> StoreError { Box::new(e) })?;
        let mut out = Vec::new();
        for (k, _) in fwd_rows {
            let Some((_, mrep)) = decode_fwd_link_key(&k) else {
                continue;
            };
            let rev_rows = cold
                .prefix(&encode_rev_mrep_kind_prefix(&mrep, target_kind))
                .map_err(|e| -> StoreError { Box::new(e) })?;
            for (rk, _) in rev_rows {
                if let Some((_, target_crep)) = decode_rev_link_key(&rk) {
                    out.push((target_crep, mrep.clone()));
                }
            }
        }
        Ok(out)
    }
}

fn unwrap_mrep_frame(framed: &Bytes) -> Option<Bytes> {
    if framed.len() >= 4 && framed[..4] == MREP_BLOCK_MAGIC {
        Some(framed.slice(4..))
    } else {
        None
    }
}

fn verify_mrep_frame(expected_hash: TreeHash, framed: &Bytes) -> Result<Bytes, StoreError> {
    if framed.len() < 4 || framed[..4] != MREP_BLOCK_MAGIC {
        return Err(Box::new(ProviderError::CorruptBlock {
            hash: expected_hash,
            reason: "mrep block missing PARM magic header".into(),
        }));
    }
    let payload = framed.slice(4..);
    let actual = MrepId::block_hash_for_payload(&payload);
    if actual != expected_hash {
        return Err(Box::new(ProviderError::CorruptBlock {
            hash: expected_hash,
            reason: format!("mrep block digest mismatch (actual {actual})"),
        }));
    }
    Ok(payload)
}

// ---------------------------------------------------------------------------
// Self-Delimiting Binary Key Codec for Bipartite `OrderedProtoMap`
// ---------------------------------------------------------------------------

fn write_len_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&bytes[..len as usize]);
}

fn read_len_str(cur: &mut &[u8]) -> Option<String> {
    if cur.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([cur[0], cur[1]]) as usize;
    *cur = &cur[2..];
    if cur.len() < len {
        return None;
    }
    let s = std::str::from_utf8(&cur[..len]).ok()?.to_owned();
    *cur = &cur[len..];
    Some(s)
}

fn write_tree_hash(out: &mut Vec<u8>, h: TreeHash) {
    out.push(h.algorithm_id().as_u8());
    out.extend_from_slice(h.as_bytes());
}

fn read_tree_hash(cur: &mut &[u8]) -> Option<TreeHash> {
    if cur.len() < 33 {
        return None;
    }
    let alg = AlgorithmId::from_u8(cur[0]).ok()?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&cur[1..33]);
    *cur = &cur[33..];
    Some(TreeHash::with_algorithm_id(alg, bytes))
}

fn write_json_params(out: &mut Vec<u8>, p: JsonRepParams) {
    let flags = u8::from(p.use_proto_names) | (u8::from(p.emit_int64_as_strings) << 1);
    out.push(flags);
}

fn read_json_params(cur: &mut &[u8]) -> Option<JsonRepParams> {
    let (&flags, rest) = cur.split_first()?;
    *cur = rest;
    Some(JsonRepParams {
        use_proto_names: (flags & 1) != 0,
        emit_int64_as_strings: (flags & 2) != 0,
    })
}

fn write_crep_kind(out: &mut Vec<u8>, kind: &CrepKind) {
    match kind {
        CrepKind::ProtoMessage {
            full_name,
            schema_digest,
        } => {
            out.push(0x01);
            write_len_str(out, full_name);
            match schema_digest {
                None => out.push(0x00),
                Some(h) => {
                    out.push(0x01);
                    write_tree_hash(out, *h);
                }
            }
        }
        CrepKind::JsonValue => out.push(0x02),
        CrepKind::OpaqueBytes => out.push(0x03),
        CrepKind::Custom(name) => {
            out.push(0x04);
            write_len_str(out, name);
        }
    }
}

fn read_crep_kind(cur: &mut &[u8]) -> Option<CrepKind> {
    let (&tag, rest) = cur.split_first()?;
    *cur = rest;
    match tag {
        0x01 => {
            let full_name = read_len_str(cur)?;
            let (&has_schema, rest2) = cur.split_first()?;
            *cur = rest2;
            let schema_digest = match has_schema {
                0x00 => None,
                0x01 => Some(read_tree_hash(cur)?),
                _ => return None,
            };
            Some(CrepKind::ProtoMessage {
                full_name,
                schema_digest,
            })
        }
        0x02 => Some(CrepKind::JsonValue),
        0x03 => Some(CrepKind::OpaqueBytes),
        0x04 => Some(CrepKind::Custom(read_len_str(cur)?)),
        _ => None,
    }
}

fn write_crep_id(out: &mut Vec<u8>, crep: &CrepId) {
    write_crep_kind(out, &crep.kind);
    write_tree_hash(out, crep.hash);
}

fn read_crep_id(cur: &mut &[u8]) -> Option<CrepId> {
    let kind = read_crep_kind(cur)?;
    let hash = read_tree_hash(cur)?;
    Some(CrepId { kind, hash })
}

pub(crate) fn encode_crep_kind_key(kind: &CrepKind, out: &mut Vec<u8>) {
    write_crep_kind(out, kind);
}

pub(crate) fn encode_rep_id_key(rep: &RepId, out: &mut Vec<u8>) {
    write_rep_id(out, rep);
}

fn write_rep_id(out: &mut Vec<u8>, rep: &RepId) {
    match rep {
        RepId::ProtoWire => out.push(0x01),
        RepId::JsonRaw => out.push(0x02),
        RepId::JsonCanonical => out.push(0x03),
        RepId::Der => out.push(0x04),
        RepId::Layout(abi) => {
            out.push(0x05);
            write_len_str(out, abi);
        }
        RepId::Custom(name) => {
            out.push(0x06);
            write_len_str(out, name);
        }
        RepId::ProtoJson(params) => {
            out.push(0x07);
            write_json_params(out, *params);
        }
        RepId::ProjectedJson {
            plane_digest,
            params,
        } => {
            out.push(0x08);
            write_tree_hash(out, *plane_digest);
            write_json_params(out, *params);
        }
        RepId::ProtoWireExact => out.push(0x09),
    }
}

fn read_rep_id(cur: &mut &[u8]) -> Option<RepId> {
    let (&tag, rest) = cur.split_first()?;
    *cur = rest;
    match tag {
        0x01 => Some(RepId::ProtoWire),
        0x02 => Some(RepId::JsonRaw),
        0x03 => Some(RepId::JsonCanonical),
        0x04 => Some(RepId::Der),
        0x05 => Some(RepId::Layout(read_len_str(cur)?)),
        0x06 => Some(RepId::Custom(read_len_str(cur)?)),
        0x07 => Some(RepId::ProtoJson(read_json_params(cur)?)),
        0x08 => {
            let plane_digest = read_tree_hash(cur)?;
            let params = read_json_params(cur)?;
            Some(RepId::ProjectedJson {
                plane_digest,
                params,
            })
        }
        0x09 => Some(RepId::ProtoWireExact),
        _ => None,
    }
}

fn write_mrep_id(out: &mut Vec<u8>, mrep: &MrepId) {
    write_rep_id(out, &mrep.rep);
    write_tree_hash(out, mrep.block_hash);
}

fn read_mrep_id(cur: &mut &[u8]) -> Option<MrepId> {
    let rep = read_rep_id(cur)?;
    let block_hash = read_tree_hash(cur)?;
    Some(MrepId { rep, block_hash })
}

fn encode_fwd_crep_prefix(crep: &CrepId) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.push(DIR_CREP_TO_MREP);
    write_crep_id(&mut out, crep);
    out
}

fn encode_fwd_crep_rep_prefix(crep: &CrepId, rep: &RepId) -> Vec<u8> {
    let mut out = encode_fwd_crep_prefix(crep);
    write_rep_id(&mut out, rep);
    out
}

fn encode_fwd_link_key(crep: &CrepId, mrep: &MrepId) -> Vec<u8> {
    let mut out = encode_fwd_crep_prefix(crep);
    write_mrep_id(&mut out, mrep);
    out
}

fn decode_fwd_link_key(bytes: &[u8]) -> Option<(CrepId, MrepId)> {
    let (&dir, mut cur) = bytes.split_first()?;
    if dir != DIR_CREP_TO_MREP {
        return None;
    }
    let crep = read_crep_id(&mut cur)?;
    let mrep = read_mrep_id(&mut cur)?;
    if !cur.is_empty() {
        return None;
    }
    Some((crep, mrep))
}

fn encode_rev_mrep_prefix(mrep: &MrepId) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.push(DIR_MREP_TO_CREP);
    write_mrep_id(&mut out, mrep);
    out
}

fn encode_rev_mrep_kind_prefix(mrep: &MrepId, kind: &CrepKind) -> Vec<u8> {
    let mut out = encode_rev_mrep_prefix(mrep);
    write_crep_kind(&mut out, kind);
    out
}

fn encode_rev_link_key(mrep: &MrepId, crep: &CrepId) -> Vec<u8> {
    let mut out = encode_rev_mrep_prefix(mrep);
    write_crep_id(&mut out, crep);
    out
}

fn decode_rev_link_key(bytes: &[u8]) -> Option<(MrepId, CrepId)> {
    let (&dir, mut cur) = bytes.split_first()?;
    if dir != DIR_MREP_TO_CREP {
        return None;
    }
    let mrep = read_mrep_id(&mut cur)?;
    let crep = read_crep_id(&mut cur)?;
    if !cur.is_empty() {
        return None;
    }
    Some((mrep, crep))
}

// ---------------------------------------------------------------------------
// RepDemand, Mutable `RepNodeBuilder`, Persistent COW `RepNode`, and `MultiRepArc`
// ---------------------------------------------------------------------------

/// Set of physical representations to keep warm for a [`MultiRepArc`] or [`RepArena`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepDemand {
    reps: BTreeSet<RepId>,
}

impl RepDemand {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, rep: RepId) -> Self {
        self.reps.insert(rep);
        self
    }

    pub fn require(&mut self, rep: RepId) {
        self.reps.insert(rep);
    }

    pub fn release(&mut self, rep: &RepId) -> bool {
        self.reps.remove(rep)
    }

    pub fn contains(&self, rep: &RepId) -> bool {
        self.reps.contains(rep)
    }

    pub fn demanded(&self) -> impl Iterator<Item = &RepId> {
        self.reps.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.reps.is_empty()
    }
}

/// Child selector key in the persistent COW [`RepNode`] shadow tree.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RepChildKey {
    Field(u32),
    Index(u32, usize),
    MapKey(u32, MapKey),
}

/// Mutable builder for constructing a [`RepNode`] with N children in O(N log N) without cloning
/// intermediate maps, then freezing once via [`Self::build`] or [`Self::build_arc`].
#[derive(Clone, Debug, Default)]
pub struct RepNodeBuilder {
    crep_kind: CrepKind,
    reps: BTreeMap<RepId, Bytes>,
    children: BTreeMap<RepChildKey, Arc<RepNode>>,
}

impl RepNodeBuilder {
    pub fn new(crep_kind: CrepKind) -> Self {
        Self {
            crep_kind,
            reps: BTreeMap::new(),
            children: BTreeMap::new(),
        }
    }

    pub fn insert_rep(&mut self, rep: RepId, bytes: Bytes) {
        self.reps.insert(rep, bytes);
    }

    pub fn insert_child(&mut self, key: RepChildKey, child: Arc<RepNode>) {
        self.children.insert(key, child);
    }

    pub fn build(self) -> RepNode {
        RepNode {
            crep_kind: self.crep_kind,
            reps: self.reps,
            children: self.children,
        }
    }

    pub fn build_arc(self) -> Arc<RepNode> {
        Arc::new(self.build())
    }
}

/// Persistent copy-on-write shadow node attaching its own [`CrepKind`] and resident `mrep`s to a
/// subtree of a [`ProtoArc`].
#[derive(Clone, Debug, Default)]
pub struct RepNode {
    crep_kind: CrepKind,
    reps: BTreeMap<RepId, Bytes>,
    children: BTreeMap<RepChildKey, Arc<RepNode>>,
}

impl RepNode {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_crep_kind(crep_kind: CrepKind) -> Self {
        Self {
            crep_kind,
            reps: BTreeMap::new(),
            children: BTreeMap::new(),
        }
    }

    pub fn crep_kind(&self) -> &CrepKind {
        &self.crep_kind
    }

    pub fn reps(&self) -> &BTreeMap<RepId, Bytes> {
        &self.reps
    }

    pub fn children(&self) -> &BTreeMap<RepChildKey, Arc<RepNode>> {
        &self.children
    }

    pub fn child(&self, key: &RepChildKey) -> Option<&Arc<RepNode>> {
        self.children.get(key)
    }

    pub fn get(&self, rep: &RepId) -> Option<&Bytes> {
        self.reps.get(rep)
    }

    pub fn with_rep(&self, rep: RepId, bytes: Bytes) -> Self {
        let mut next = self.clone();
        next.reps.insert(rep, bytes);
        next
    }

    pub fn with_child(&self, key: RepChildKey, child: Arc<RepNode>) -> Self {
        let mut next = self.clone();
        next.children.insert(key, child);
        next
    }

    pub fn count_resident(&self, rep: &RepId) -> usize {
        let self_hit = usize::from(self.reps.contains_key(rep));
        self_hit
            + self
                .children
                .values()
                .map(|c| c.count_resident(rep))
                .sum::<usize>()
    }

    fn insert_at_path(
        &self,
        steps: &[PathStep],
        crep_kind: Option<&CrepKind>,
        rep: RepId,
        bytes: Bytes,
    ) -> Self {
        let mut next = self.clone();
        if steps.is_empty() {
            if let Some(k) = crep_kind {
                next.crep_kind = k.clone();
            }
            next.reps.insert(rep, bytes);
            return next;
        }
        let Some(key) = step_to_child_key(&steps[0]) else {
            return next;
        };
        let child = next
            .children
            .get(&key)
            .map(|c| c.insert_at_path(&steps[1..], crep_kind, rep.clone(), bytes.clone()))
            .unwrap_or_else(|| RepNode::new().insert_at_path(&steps[1..], crep_kind, rep, bytes));
        next.children.insert(key, Arc::new(child));
        next
    }

    fn lookup_at_path(&self, steps: &[PathStep]) -> Option<&RepNode> {
        if steps.is_empty() {
            return Some(self);
        }
        let key = step_to_child_key(&steps[0])?;
        self.children
            .get(&key)
            .and_then(|c| c.lookup_at_path(&steps[1..]))
    }

    /// Invalidate cached representations in-place for `(steps, op)`, preserving untouched siblings
    /// AND shifting subsequent repeated-element indices down by 1 when `EditOp::Remove` deletes a
    /// repeated element (`[A, B, C]` removing index `0` shifts `B` to `0` and `C` to `1`).
    fn invalidate_edit_mut(&mut self, steps: &[PathStep], op: &EditOp) {
        self.reps.clear();
        if steps.is_empty() {
            self.children.clear();
            return;
        }
        let step = &steps[0];
        let Some(key) = step_to_child_key(step) else {
            self.children.retain(|k, _| match k {
                RepChildKey::Field(f) | RepChildKey::Index(f, _) | RepChildKey::MapKey(f, _) => {
                    *f != step.field_number
                }
            });
            return;
        };
        if step.subscript.is_none() && steps.len() == 1 {
            // Whole field mutated (Set or Remove on singular, list, or map field).
            self.children.retain(|k, _| match k {
                RepChildKey::Field(f) | RepChildKey::Index(f, _) | RepChildKey::MapKey(f, _) => {
                    *f != step.field_number
                }
            });
            return;
        }
        if steps.len() == 1 {
            self.children.remove(&RepChildKey::Field(step.field_number));
            match (&step.subscript, op) {
                (Some(Subscript::Index(removed_idx)), EditOp::Remove) => {
                    // Remove `removed_idx` and shift every subsequent index `k > removed_idx`
                    // down to `k - 1` using range lookup so other fields/maps are untouched.
                    let fnum = step.field_number;
                    let removed_idx = *removed_idx;
                    self.children.remove(&RepChildKey::Index(fnum, removed_idx));
                    if removed_idx < usize::MAX {
                        let start = RepChildKey::Index(fnum, removed_idx + 1);
                        let end = RepChildKey::Index(fnum, usize::MAX);
                        let keys_to_shift: Vec<usize> = self
                            .children
                            .range(start..=end)
                            .filter_map(|(k, _)| match k {
                                RepChildKey::Index(f, idx) if *f == fnum => Some(*idx),
                                _ => None,
                            })
                            .collect();
                        for old_idx in keys_to_shift {
                            if let Some(child) =
                                self.children.remove(&RepChildKey::Index(fnum, old_idx))
                            {
                                self.children
                                    .insert(RepChildKey::Index(fnum, old_idx - 1), child);
                            }
                        }
                    }
                }
                _ => {
                    self.children.remove(&key);
                }
            }
            return;
        }
        // Descending deeper into a nested message: if descending through a subscripted element
        // (`items[9].balance` or `map["k"].x`), invalidate any whole-field rep on `Field(fnum)`
        // before recursing into the specific subscript child via `Arc::make_mut`.
        if step.subscript.is_some() {
            self.children.remove(&RepChildKey::Field(step.field_number));
        }
        if let Some(existing) = self.children.get_mut(&key) {
            Arc::make_mut(existing).invalidate_edit_mut(&steps[1..], op);
        }
    }
}

fn step_to_child_key(step: &PathStep) -> Option<RepChildKey> {
    match &step.subscript {
        None => Some(RepChildKey::Field(step.field_number)),
        Some(Subscript::Index(i)) => Some(RepChildKey::Index(step.field_number, *i)),
        Some(Subscript::Key(k)) => Some(RepChildKey::MapKey(step.field_number, k.clone())),
        Some(Subscript::Wildcard | Subscript::Range(_)) => None,
    }
}

/// A canonical [`ProtoArc`] tagged with its [`CrepKind`], paired with a persistent COW shadow tree
/// of per-subtree [`CrepKind`] + resident physical representations (`mrep`s) and an optional
/// shared [`RepArena`].
#[derive(Clone, Debug)]
pub struct MultiRepArc {
    crep_kind: CrepKind,
    arc: ProtoArc,
    reps: Arc<RepNode>,
    arena: Option<Arc<RepArena>>,
}

impl MultiRepArc {
    pub fn from_arc(arc: ProtoArc) -> Self {
        let kind = CrepKind::default();
        Self {
            reps: Arc::new(RepNode::with_crep_kind(kind.clone())),
            crep_kind: kind,
            arc,
            arena: None,
        }
    }

    pub fn with_crep_and_reps(crep_kind: CrepKind, arc: ProtoArc, reps: Arc<RepNode>) -> Self {
        Self {
            crep_kind,
            arc,
            reps,
            arena: None,
        }
    }

    pub fn with_rep_tree(arc: ProtoArc, reps: Arc<RepNode>) -> Self {
        let kind = reps.crep_kind().clone();
        Self::with_crep_and_reps(kind, arc, reps)
    }

    #[must_use]
    pub fn with_crep_kind(mut self, kind: CrepKind) -> Self {
        self.crep_kind = kind.clone();
        let mut next_root = (*self.reps).clone();
        next_root.crep_kind = kind;
        self.reps = Arc::new(next_root);
        self
    }

    pub fn crep_kind(&self) -> &CrepKind {
        &self.crep_kind
    }

    pub fn crep_id(&self) -> Result<CrepId, ArcError> {
        Ok(CrepId::new(
            self.crep_kind.clone(),
            self.arc.try_tree_hash()?,
        ))
    }

    #[must_use]
    pub fn with_arena(mut self, arena: Arc<RepArena>) -> Self {
        self.arena = Some(arena);
        self
    }

    pub fn with_root_rep(self, rep: RepId, bytes: Bytes) -> Result<Self, ArcError> {
        let next_reps = Arc::new(self.reps.with_rep(rep.clone(), bytes.clone()));
        if let Some(arena) = &self.arena {
            let crep = CrepId::new(self.crep_kind.clone(), self.arc.try_tree_hash()?);
            arena.attach(crep, rep, bytes);
        }
        Ok(Self {
            crep_kind: self.crep_kind,
            arc: self.arc,
            reps: next_reps,
            arena: self.arena,
        })
    }

    /// Attach a resident physical representation at `path` (empty path = root) using the subtree's
    /// explicit `crep_kind`.
    pub fn attach_subtree_rep_with_kind(
        &self,
        path: &FieldPath,
        crep_kind: CrepKind,
        rep: RepId,
        bytes: Bytes,
    ) -> Result<Self, ArcError> {
        let next_reps = Arc::new(self.reps.insert_at_path(
            path.steps(),
            Some(&crep_kind),
            rep.clone(),
            bytes.clone(),
        ));
        if let Some(arena) = &self.arena
            && let Some(sub) = subtree_node_at(self.arc.root(), path.steps())
        {
            let crep = CrepId::new(crep_kind, sub.try_tree_hash()?);
            arena.attach(crep, rep, bytes);
        }
        Ok(Self {
            crep_kind: self.crep_kind.clone(),
            arc: self.arc.clone(),
            reps: next_reps,
            arena: self.arena.clone(),
        })
    }

    /// Attach a resident physical representation at `path`, preserving any existing subtree
    /// [`CrepKind`] already recorded at `path` (or defaulting to root's kind for empty path).
    pub fn attach_subtree_rep(
        &self,
        path: &FieldPath,
        rep: RepId,
        bytes: Bytes,
    ) -> Result<Self, ArcError> {
        let existing_kind = self
            .reps
            .lookup_at_path(path.steps())
            .map(|n| n.crep_kind().clone())
            .unwrap_or_else(|| {
                if path.steps().is_empty() {
                    self.crep_kind.clone()
                } else {
                    CrepKind::default()
                }
            });
        self.attach_subtree_rep_with_kind(path, existing_kind, rep, bytes)
    }

    pub fn as_arc(&self) -> &ProtoArc {
        &self.arc
    }

    pub fn into_arc(self) -> ProtoArc {
        self.arc
    }

    pub fn rep_tree(&self) -> &Arc<RepNode> {
        &self.reps
    }

    pub fn arena(&self) -> Option<&Arc<RepArena>> {
        self.arena.as_ref()
    }

    pub fn get_rep(&self, rep: &RepId) -> Option<Bytes> {
        if let Some(b) = self.reps.get(rep) {
            return Some(b.clone());
        }
        if let Some(arena) = &self.arena
            && let Ok(crep) = self.crep_id()
        {
            return arena.get(&crep, rep);
        }
        None
    }

    /// Look up a resident representation at `path` requiring an exact [`CrepKind`] match
    /// (preventing cross-schema reuse when two nested schemas share a structural `TreeHash`).
    pub fn get_subtree_rep_for_kind(
        &self,
        path: &FieldPath,
        expected_kind: &CrepKind,
        rep: &RepId,
    ) -> Option<Bytes> {
        if let Some(node) = self.reps.lookup_at_path(path.steps())
            && node.crep_kind() == expected_kind
            && let Some(b) = node.get(rep)
        {
            return Some(b.clone());
        }
        if let Some(arena) = &self.arena
            && let Some(sub) = subtree_node_at(self.arc.root(), path.steps())
            && let Ok(hash) = sub.try_tree_hash()
        {
            let crep = CrepId::new(expected_kind.clone(), hash);
            return arena.get(&crep, rep);
        }
        None
    }

    /// Look up resident representation `rep` at `path` using the [`CrepKind`] recorded on that
    /// subtree's [`RepNode`] (falling back to the arena only when a subtree `CrepKind` is known).
    pub fn get_subtree_rep(&self, path: &FieldPath, rep: &RepId) -> Option<Bytes> {
        if let Some(node) = self.reps.lookup_at_path(path.steps()) {
            if let Some(b) = node.get(rep) {
                return Some(b.clone());
            }
            if let Some(arena) = &self.arena
                && let Some(sub) = subtree_node_at(self.arc.root(), path.steps())
                && let Ok(hash) = sub.try_tree_hash()
            {
                let crep = CrepId::new(node.crep_kind().clone(), hash);
                return arena.get(&crep, rep);
            }
        } else if path.steps().is_empty() {
            return self.get_rep(rep);
        }
        None
    }

    pub fn reps_at(&self, path: &FieldPath) -> BTreeMap<RepId, Bytes> {
        let mut out = BTreeMap::new();
        if let Some(node) = self.reps.lookup_at_path(path.steps()) {
            out = node.reps().clone();
            if let Some(arena) = &self.arena
                && let Some(sub) = subtree_node_at(self.arc.root(), path.steps())
                && let Ok(hash) = sub.try_tree_hash()
            {
                let crep = CrepId::new(node.crep_kind().clone(), hash);
                for (k, v) in arena.reps_for(&crep) {
                    out.entry(k).or_insert(v);
                }
            }
        }
        out
    }

    pub fn count_resident_subtrees(&self, rep: &RepId) -> usize {
        self.reps.count_resident(rep)
    }

    /// Publish every locally attached `mrep` across the tree into `arena`, keyed by each subtree's
    /// OWN [`CrepKind`] and canonical `TreeHash` (never inheriting the root's kind for nested
    /// messages!).
    pub fn index_into_arena(&self, arena: &RepArena) -> Result<usize, ArcError> {
        index_rep_node_into_arena(self.arc.root(), &self.reps, arena)
    }

    /// Apply `diff` with structural-sharing COW, invalidating stale `mrep`s ONLY along modified
    /// paths and shifting subsequent repeated-element indices on `EditOp::Remove`.
    pub fn fork_multirep(&self, diff: &FieldDiff) -> Result<Self, ArcError> {
        let next_arc = self.arc.fork(diff)?;
        let mut next_reps = (*self.reps).clone();
        for edit in diff.edits() {
            next_reps.invalidate_edit_mut(edit.path.steps(), &edit.op);
        }
        Ok(Self {
            crep_kind: self.crep_kind.clone(),
            arc: next_arc,
            reps: Arc::new(next_reps),
            arena: self.arena.clone(),
        })
    }

    pub fn fork_and_sync(&self, diff: &FieldDiff, demand: &RepDemand) -> Result<Self, RepError> {
        let mut forked = self.fork_multirep(diff)?;
        if let Some(arena) = &forked.arena {
            let materialized = arena.sync_demanded(&forked.crep_kind, forked.arc.root(), demand)?;
            if !materialized.is_empty() {
                let mut root_rep = (*forked.reps).clone();
                for (id, bytes) in materialized {
                    root_rep.reps.insert(id, bytes);
                }
                forked.reps = Arc::new(root_rep);
            }
        }
        Ok(forked)
    }
}

fn subtree_node_at<'a>(mut node: &'a ProtoNode, steps: &[PathStep]) -> Option<&'a ProtoNode> {
    for step in steps {
        let fv = node.fields().get(&step.field_number)?;
        match (&step.subscript, fv) {
            (None, FieldValue::Message(NodeRef::Hot(child))) => node = child,
            (Some(Subscript::Index(idx)), FieldValue::Repeated(items)) => match items.get(*idx)? {
                FieldValue::Message(NodeRef::Hot(child)) => node = child,
                _ => return None,
            },
            (Some(Subscript::Key(k)), FieldValue::Map(entries)) => match entries.get(k)? {
                FieldValue::Message(NodeRef::Hot(child)) => node = child,
                _ => return None,
            },
            (Some(Subscript::Key(k)), FieldValue::MerkleMap(mm)) => match mm.get(k)? {
                FieldValue::Message(NodeRef::Hot(child)) => node = child,
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(node)
}

fn index_rep_node_into_arena(
    node: &ProtoNode,
    rep_node: &RepNode,
    arena: &RepArena,
) -> Result<usize, ArcError> {
    let mut indexed = 0usize;
    if !rep_node.reps.is_empty() {
        let crep = CrepId::new(rep_node.crep_kind.clone(), node.try_tree_hash()?);
        for (id, bytes) in &rep_node.reps {
            arena.attach(crep.clone(), id.clone(), bytes.clone());
            indexed += 1;
        }
    }
    for (key, child_rep) in &rep_node.children {
        let child_node: Option<&ProtoNode> = match key {
            RepChildKey::Field(f) => match node.fields().get(f) {
                Some(FieldValue::Message(NodeRef::Hot(c))) => Some(c),
                _ => None,
            },
            RepChildKey::Index(f, i) => match node.fields().get(f) {
                Some(FieldValue::Repeated(items)) => match items.get(*i) {
                    Some(FieldValue::Message(NodeRef::Hot(c))) => Some(c),
                    _ => None,
                },
                _ => None,
            },
            RepChildKey::MapKey(f, k) => match node.fields().get(f) {
                Some(FieldValue::Map(entries)) => match entries.get(k) {
                    Some(FieldValue::Message(NodeRef::Hot(c))) => Some(c),
                    _ => None,
                },
                Some(FieldValue::MerkleMap(mm)) => match mm.get(k) {
                    Some(FieldValue::Message(NodeRef::Hot(c))) => Some(c),
                    _ => None,
                },
                _ => None,
            },
        };
        if let Some(child_node) = child_node {
            indexed += index_rep_node_into_arena(child_node, child_rep, arena)?;
        }
    }
    Ok(indexed)
}

impl ProtoTree for MultiRepArc {
    type Error = ArcError;

    fn get(&self, path: &FieldPath) -> Result<Option<ValueView<'_>>, Self::Error> {
        ProtoTree::get(&self.arc, path)
    }

    fn get_many(&self, paths: &[FieldPath]) -> Result<Vec<Option<ValueView<'_>>>, Self::Error> {
        ProtoTree::get_many(&self.arc, paths)
    }

    fn fork(&self, diff: &FieldDiff) -> Result<Self, Self::Error> {
        self.fork_multirep(diff)
    }
}

impl RootedTree for MultiRepArc {
    type Error = ArcError;

    fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, Self::Error> {
        self.arc.root_hash(alg)
    }
}

impl ProvableTree for MultiRepArc {
    fn prove_with(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
    ) -> Result<FieldProof<TreeHash>, Self::Error> {
        self.arc.prove_with(path, alg)
    }

    fn prove_map_absence(
        &self,
        path_to_map: &FieldPath,
        target_key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<MapFieldAbsenceProof<TreeHash>, Self::Error> {
        self.arc.prove_map_absence(path_to_map, target_key, alg)
    }

    fn witness_update(
        &self,
        path: &FieldPath,
        op: &EditOp,
        alg: &dyn HasherAlg,
    ) -> Result<UpdateWitness<TreeHash>, Self::Error> {
        self.arc.witness_update(path, op, alg)
    }

    fn witness_batch(
        &self,
        diff: &FieldDiff,
        alg: &dyn HasherAlg,
    ) -> Result<WitnessNode<TreeHash>, Self::Error> {
        self.arc.witness_batch(diff, alg)
    }
}
