// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ordered 1D maps, order-preserving key codecs, verifiable range proofs, and provider-native
//! [`OrderedReader`] access (`0.5.6`).
//!
//! - [`OrderedKey`]: order-preserving big-endian encodings for `u64`, `i64` (sign-bit flipped),
//!   composite `(u64, u64)` / `(i64, u64)` tuples, and arbitrary byte keys.
//! - [`OrderedMapView`] / [`OrderedReader`]: representation-independent logical query interfaces
//!   (`get`, `lower_bound`, `upper_bound`, `predecessor`, `successor`, `range`, `prefix`).
//! - [`OrderedProtoMap`]: persistent, copy-on-write 16-way nibble-radix ordered map whose nodes
//!   compile directly to canonical `ProtoNode` (`PA3B`) blocks — compatible with SHA-256, BLAKE3,
//!   Keccak-256, every [`StorageProvider`](crate::StorageProvider), `CasArena`, and
//!   `transfer::export_manifests`.
//! - [`OrderedRangeProof`] & [`verify_ordered_range_proof`]: cryptographic inclusion +
//!   completeness proofs for any `[start, end)` range query against the 32-byte root `TreeHash`.

use std::collections::{BTreeMap, HashSet};
use std::ops::Bound;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use protoarc_rule::{
    AlgorithmId, FieldKindTag, FieldVisitor, HasherAlg, NodeKind, NodeView, RedactionMode,
    TreeHash, UnknownVisitor, encode_node_block_with as rule_encode_node_block_with,
    hash_node_block_body, hash_node_dyn, varint as rule_varint,
};

use crate::arena::{CasError, CasSlabBacking, ForkHandle, ForkWriteGuard, SlotId};
use crate::functor::{DerivationId, FunctorDemand};
use crate::mask_tree::RegionMask;
use crate::node::{ArcError, ColdRef, NodeRef, ProtoArc, ProtoNode};
use crate::provider::{
    BlockReader, BorrowedBlock, ReaderAsBlockStore, SnapshotView, WriteTransaction,
    dehydrate_into_tx,
};
use crate::provisional_chunk_config;
use crate::store::{
    BlockStore, DecodeOptions, StoreError, encode_node_block_with, hydrate_bytes_from_store,
};
use crate::value::FieldValue;

// ---------------------------------------------------------------------------
// Order-Preserving Key Encoding (`OrderedKey`)
// ---------------------------------------------------------------------------

/// Order-preserving binary key whose lexicographic byte order matches numeric/tuple order.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrderedKey(Vec<u8>);

impl OrderedKey {
    /// Encode an unsigned 64-bit integer (`u64`) in big-endian order.
    pub fn from_u64(v: u64) -> Self {
        Self(v.to_be_bytes().to_vec())
    }

    /// Encode a signed 64-bit integer (`i64`) with sign-bit flip so `i64::MIN < 0 < i64::MAX`.
    pub fn from_i64(v: i64) -> Self {
        let flipped = (v as u64) ^ (1u64 << 63);
        Self(flipped.to_be_bytes().to_vec())
    }

    /// Encode a composite `(u64, u64)` key (e.g. `(timestamp_ns, sequence_ordinal)` or
    /// `(chain_height, tx_index)`).
    pub fn from_pair_u64(first: u64, second: u64) -> Self {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&first.to_be_bytes());
        out.extend_from_slice(&second.to_be_bytes());
        Self(out)
    }

    /// Encode a composite `(i64, u64)` key (e.g. `(signed_timestamp, ordinal)`).
    pub fn from_pair_i64_u64(first: i64, second: u64) -> Self {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&((first as u64) ^ (1u64 << 63)).to_be_bytes());
        out.extend_from_slice(&second.to_be_bytes());
        Self(out)
    }

    /// Wrap arbitrary raw bytes.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Decode an 8-byte `u64` key.
    pub fn decode_u64(bytes: &[u8]) -> Option<u64> {
        let arr: [u8; 8] = bytes.try_into().ok()?;
        Some(u64::from_be_bytes(arr))
    }

    /// Decode an 8-byte sign-flipped `i64` key.
    pub fn decode_i64(bytes: &[u8]) -> Option<i64> {
        let arr: [u8; 8] = bytes.try_into().ok()?;
        Some((u64::from_be_bytes(arr) ^ (1u64 << 63)) as i64)
    }

    /// Decode a 16-byte `(u64, u64)` composite key.
    pub fn decode_pair_u64(bytes: &[u8]) -> Option<(u64, u64)> {
        if bytes.len() != 16 {
            return None;
        }
        let a = u64::from_be_bytes(bytes[..8].try_into().ok()?);
        let b = u64::from_be_bytes(bytes[8..16].try_into().ok()?);
        Some((a, b))
    }
}

impl AsRef<[u8]> for OrderedKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Representation-Independent Logical Ordered Query Traits
// ---------------------------------------------------------------------------

/// Representation-independent logical 1D ordered map view.
pub trait OrderedMapView {
    type Error;

    fn get(&self, key: &[u8]) -> Result<Option<Bytes>, Self::Error>;
    fn contains(&self, key: &[u8]) -> Result<bool, Self::Error> {
        Ok(self.get(key)?.is_some())
    }
    /// First entry with `k >= key`.
    fn lower_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, Self::Error>;
    /// First entry with `k > key`.
    fn upper_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, Self::Error>;
    /// Greatest entry with `k < key`.
    fn predecessor(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, Self::Error>;
    /// Least entry with `k > key` (alias for `upper_bound`).
    fn successor(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, Self::Error> {
        self.upper_bound(key)
    }
    /// All entries in `[start, end)` (or inclusive/unbounded bounds) in ascending byte order.
    fn range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, Self::Error>;
    /// All entries whose key begins with `prefix`, in ascending byte order.
    fn prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Bytes)>, Self::Error>;
}

/// Dyn-compatible provider-native ordered secondary index reader (Layout 3 acceleration).
///
/// Implemented by storage providers (such as `RedbSnapshot`) that maintain native ordered B-tree
/// indexes atomically alongside `PublishedManifest`s inside the same MVCC `SnapshotView`.
pub trait OrderedReader: Send + Sync {
    fn ordered_get(&self, index: &str, key: &[u8]) -> Result<Option<Bytes>, StoreError>;
    fn ordered_lower_bound(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError>;
    fn ordered_upper_bound(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError>;
    fn ordered_predecessor(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError>;
    fn ordered_successor(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        self.ordered_upper_bound(index, key)
    }
    fn ordered_range(
        &self,
        index: &str,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError>;
    fn ordered_prefix(
        &self,
        index: &str,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError>;

    /// Return the canonical [`OrderedProtoMap`] root hash currently mirrored by `index`, if
    /// tracked by the provider. Used by [`SnapshotOrderedView`] to verify native acceleration
    /// matches the exact requested `TreeHash` before dispatching.
    fn ordered_index_root(&self, _index: &str) -> Result<Option<TreeHash>, StoreError> {
        Ok(None)
    }
}

/// Dyn-compatible provider-native ordered secondary index writer committed atomically inside a
/// [`WriteTransaction`].
pub trait OrderedWriter {
    fn put_ordered_entry(
        &mut self,
        index: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StoreError>;
    fn delete_ordered_entry(&mut self, index: &str, key: &[u8]) -> Result<(), StoreError>;
    fn clear_ordered_index(&mut self, index: &str) -> Result<(), StoreError>;
    /// Record the canonical [`OrderedProtoMap`] root hash that `index` mirrors as of this
    /// transaction's commit.
    fn set_ordered_index_root(&mut self, index: &str, root: TreeHash) -> Result<(), StoreError>;
}

/// View adapter binding one named secondary index on an [`OrderedReader`] to [`OrderedMapView`].
#[derive(Clone, Copy)]
pub struct OrderedIndexView<'a, R: OrderedReader + ?Sized> {
    reader: &'a R,
    index: &'a str,
}

impl<'a, R: OrderedReader + ?Sized> OrderedIndexView<'a, R> {
    pub const fn new(reader: &'a R, index: &'a str) -> Self {
        Self { reader, index }
    }
}

impl<R: OrderedReader + ?Sized> OrderedMapView for OrderedIndexView<'_, R> {
    type Error = StoreError;

    fn get(&self, key: &[u8]) -> Result<Option<Bytes>, StoreError> {
        self.reader.ordered_get(self.index, key)
    }

    fn lower_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        self.reader.ordered_lower_bound(self.index, key)
    }

    fn upper_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        self.reader.ordered_upper_bound(self.index, key)
    }

    fn predecessor(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        self.reader.ordered_predecessor(self.index, key)
    }

    fn range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        self.reader.ordered_range(self.index, start, end)
    }

    fn prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        self.reader.ordered_prefix(self.index, prefix)
    }
}

// ---------------------------------------------------------------------------
// OrderedProtoMap: Persistent COW 16-Way Nibble-Radix Ordered Map (`PA3B`)
// ---------------------------------------------------------------------------

// Canonical field numbers inside each `NodeKind::Bucket` (`PA3B`) node:
// - field 1: compressed path nibbles (`Bytes`: `[nibble_count_hi, nibble_count_lo, packed...]`)
// - field 2: optional exact-key value (`Bytes`)
// - fields 16..=31: child subtree for nibble `0..=15` (`Message`)
const FIELD_PATH_NIBBLES: u32 = 1;
const FIELD_VALUE: u32 = 2;
const FIELD_CHILD_BASE: u32 = 16;

#[derive(Debug)]
struct OrderedNode {
    /// Compressed nibble path segment (`0..=15` each).
    prefix: Vec<u8>,
    /// Value stored at the exact key terminating at this node.
    value: Option<Bytes>,
    /// 16-way nibble children in ascending lexicographic order (`0..=15`).
    children: [Option<Arc<OrderedNode>>; 16],
    /// Memoized canonical `PA3B` root digest (`40 B` instead of retaining a full hot `ProtoNode`
    /// `BTreeMap` mirror!). Not cloned across COW mutations so untouched `Arc<OrderedNode>`
    /// subtrees short-circuit `root_hash`, `dehydrate_into_tx`, and `dehydrate_into_fork` in
    /// `O(log_16 N)` with zero extra heap!
    hash_cache: OnceLock<(AlgorithmId, TreeHash)>,
}

impl Clone for OrderedNode {
    fn clone(&self) -> Self {
        Self {
            prefix: self.prefix.clone(),
            value: self.value.clone(),
            children: self.children.clone(),
            hash_cache: OnceLock::new(),
        }
    }
}

impl PartialEq for OrderedNode {
    fn eq(&self, other: &Self) -> bool {
        self.prefix == other.prefix && self.value == other.value && self.children == other.children
    }
}

impl Eq for OrderedNode {}

impl OrderedNode {
    fn leaf(prefix: Vec<u8>, value: Bytes) -> Self {
        Self {
            prefix,
            value: Some(value),
            children: std::array::from_fn(|_| None),
            hash_cache: OnceLock::new(),
        }
    }

    fn is_empty_node(&self) -> bool {
        self.value.is_none() && self.children.iter().all(Option::is_none)
    }

    fn child_count(&self) -> usize {
        self.children.iter().filter(|c| c.is_some()).count()
    }

    /// Zero-allocation canonical `PA3B` [`NodeView`] over an [`OrderedNode`] whose value fits
    /// inline (`<= inline_bytes_threshold`), bypassing `BTreeMap` and `ProtoNode` construction.
    fn encode_inline_pa3b(
        &self,
        alg: &dyn HasherAlg,
        child_hashes: &[Option<TreeHash>; 16],
    ) -> Result<Vec<u8>, ArcError> {
        let mut packed_buf = [0u8; 66];
        let packed_vec;
        let packed_slice: &[u8] = if self.prefix.is_empty() {
            &[]
        } else {
            let need = 2 + self.prefix.len().div_ceil(2);
            if need <= packed_buf.len() {
                pack_nibbles_into(&self.prefix, &mut packed_buf[..need]);
                &packed_buf[..need]
            } else {
                packed_vec = pack_nibbles(&self.prefix);
                &packed_vec
            }
        };
        let view = OrderedNodeView {
            packed_prefix: packed_slice,
            value: self.value.as_deref(),
            child_hashes,
        };
        let cfg = provisional_chunk_config();
        Ok(rule_encode_node_block_with(
            alg,
            &view,
            &cfg,
            RedactionMode::None,
        )?)
    }

    fn is_inline_value(&self) -> bool {
        let cfg = provisional_chunk_config();
        self.value
            .as_ref()
            .is_none_or(|v| v.len() <= cfg.inline_bytes_threshold)
    }

    /// Build a single-level canonical `PA3B` [`ProtoNode`] referencing children by their cached
    /// 32-byte cold [`TreeHash`]es — used as the fallback for values exceeding `inline_bytes_threshold`.
    fn to_shallow_proto_node(&self, alg: &dyn HasherAlg) -> Result<Arc<ProtoNode>, ArcError> {
        let mut fields = BTreeMap::new();
        if !self.prefix.is_empty() {
            fields.insert(
                FIELD_PATH_NIBBLES,
                FieldValue::Bytes(Bytes::from(pack_nibbles(&self.prefix))),
            );
        }
        if let Some(val) = &self.value {
            fields.insert(FIELD_VALUE, FieldValue::Bytes(val.clone()));
        }
        for (nibble, child_opt) in self.children.iter().enumerate() {
            if let Some(child) = child_opt {
                let ch = child.root_hash(alg)?;
                fields.insert(
                    FIELD_CHILD_BASE + nibble as u32,
                    FieldValue::Message(NodeRef::cold(ch)),
                );
            }
        }
        Ok(Arc::new(ProtoNode::new_with_kind(
            NodeKind::Bucket,
            RedactionMode::None,
            fields,
            Vec::new(),
        )))
    }

    /// Compute (and memoize) this subtree's canonical `PA3B` [`TreeHash`] under `alg` with zero
    /// `BTreeMap` or `ProtoNode` allocation for inline-value buckets.
    fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        let alg_id = alg.algorithm_id();
        if let Some(&(cached_alg, h)) = self.hash_cache.get()
            && cached_alg == alg_id
        {
            return Ok(h);
        }
        let h = if self.is_inline_value() {
            let mut child_hashes: [Option<TreeHash>; 16] = [None; 16];
            for (nibble, child_opt) in self.children.iter().enumerate() {
                if let Some(child) = child_opt {
                    child_hashes[nibble] = Some(child.root_hash(alg)?);
                }
            }
            let mut packed_buf = [0u8; 66];
            let packed_vec;
            let packed_slice: &[u8] = if self.prefix.is_empty() {
                &[]
            } else {
                let need = 2 + self.prefix.len().div_ceil(2);
                if need <= packed_buf.len() {
                    pack_nibbles_into(&self.prefix, &mut packed_buf[..need]);
                    &packed_buf[..need]
                } else {
                    packed_vec = pack_nibbles(&self.prefix);
                    &packed_vec
                }
            };
            let view = OrderedNodeView {
                packed_prefix: packed_slice,
                value: self.value.as_deref(),
                child_hashes: &child_hashes,
            };
            let cfg = provisional_chunk_config();
            hash_node_dyn(alg, &cfg, RedactionMode::None, &view)?
        } else {
            self.to_shallow_proto_node(alg)?.hash_for(alg)?
        };
        let _ = self.hash_cache.set((alg_id, h));
        Ok(h)
    }

    /// Compute (and memoize) the canonical `PA3B` [`TreeHash`] AND return the already-constructed
    /// shallow [`ProtoNode`] on a cache miss for chunked-value fallback.
    fn root_hash_and_shallow(
        &self,
        alg: &dyn HasherAlg,
    ) -> Result<(TreeHash, Option<Arc<ProtoNode>>), ArcError> {
        let alg_id = alg.algorithm_id();
        if let Some(&(cached_alg, h)) = self.hash_cache.get()
            && cached_alg == alg_id
        {
            return Ok((h, None));
        }
        let shallow = self.to_shallow_proto_node(alg)?;
        let h = shallow.hash_for(alg)?;
        let _ = self.hash_cache.set((alg_id, h));
        Ok((h, Some(shallow)))
    }

    fn to_proto_node(&self) -> Arc<ProtoNode> {
        let mut fields = BTreeMap::new();
        if !self.prefix.is_empty() {
            fields.insert(
                FIELD_PATH_NIBBLES,
                FieldValue::Bytes(Bytes::from(pack_nibbles(&self.prefix))),
            );
        }
        if let Some(val) = &self.value {
            fields.insert(FIELD_VALUE, FieldValue::Bytes(val.clone()));
        }
        for (nibble, child_opt) in self.children.iter().enumerate() {
            if let Some(child) = child_opt {
                fields.insert(
                    FIELD_CHILD_BASE + nibble as u32,
                    FieldValue::Message(NodeRef::Hot(child.to_proto_node())),
                );
            }
        }
        Arc::new(ProtoNode::new_with_kind(
            NodeKind::Bucket,
            RedactionMode::None,
            fields,
            Vec::new(),
        ))
    }

    fn from_proto_node(node: &ProtoNode) -> Result<Self, ArcError> {
        let prefix = match node.fields().get(&FIELD_PATH_NIBBLES) {
            Some(FieldValue::Bytes(b)) => unpack_nibbles(b)?,
            None => Vec::new(),
            other => {
                return Err(ArcError::DecodeBlock(format!(
                    "unexpected ordered path field: {other:?}"
                )));
            }
        };
        let value = match node.fields().get(&FIELD_VALUE) {
            Some(FieldValue::Bytes(b)) => Some(b.clone()),
            None => None,
            other => {
                return Err(ArcError::DecodeBlock(format!(
                    "unexpected ordered value field: {other:?}"
                )));
            }
        };
        let mut children: [Option<Arc<OrderedNode>>; 16] = std::array::from_fn(|_| None);
        for (nibble, slot) in children.iter_mut().enumerate() {
            let fnum = FIELD_CHILD_BASE + nibble as u32;
            if let Some(fv) = node.fields().get(&fnum) {
                match fv {
                    FieldValue::Message(NodeRef::Hot(child)) => {
                        *slot = Some(Arc::new(Self::from_proto_node(child)?));
                    }
                    other => {
                        return Err(ArcError::DecodeBlock(format!(
                            "expected hydrated child bucket at field {fnum}, got {other:?}"
                        )));
                    }
                }
            }
        }
        Ok(Self {
            prefix,
            value,
            children,
            hash_cache: OnceLock::new(),
        })
    }
}

struct OrderedNodeView<'a> {
    packed_prefix: &'a [u8],
    value: Option<&'a [u8]>,
    child_hashes: &'a [Option<TreeHash>; 16],
}

impl NodeView<TreeHash> for OrderedNodeView<'_> {
    fn kind(&self) -> NodeKind {
        NodeKind::Bucket
    }

    fn field_count(&self) -> usize {
        usize::from(!self.packed_prefix.is_empty())
            + usize::from(self.value.is_some())
            + self.child_hashes.iter().filter(|c| c.is_some()).count()
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        if !self.packed_prefix.is_empty() {
            visitor.visit_bytes(FIELD_PATH_NIBBLES, self.packed_prefix)?;
        }
        if let Some(val) = self.value {
            visitor.visit_bytes(FIELD_VALUE, val)?;
        }
        for (nibble, ch_opt) in self.child_hashes.iter().enumerate() {
            if let Some(ch) = ch_opt {
                visitor.visit_message_digest(FIELD_CHILD_BASE + nibble as u32, *ch)?;
            }
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        0
    }

    fn visit_unknown<V: UnknownVisitor>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

fn dehydrate_ordered_node_into_tx<R, Tx>(
    node: &OrderedNode,
    alg: &dyn HasherAlg,
    reader: &R,
    tx: &mut Tx,
    written: &mut HashSet<TreeHash>,
) -> Result<TreeHash, ArcError>
where
    R: BlockReader + ?Sized,
    Tx: WriteTransaction + ?Sized,
{
    if let Some(&(cached_alg, h)) = node.hash_cache.get()
        && cached_alg == alg.algorithm_id()
        && (written.contains(&h)
            || reader
                .contains(&h)
                .map_err(|e| ArcError::Store(e.to_string()))?)
    {
        return Ok(h);
    }

    if node.is_inline_value() {
        let mut child_hashes: [Option<TreeHash>; 16] = [None; 16];
        for (nibble, child_opt) in node.children.iter().enumerate() {
            if let Some(child) = child_opt {
                child_hashes[nibble] = Some(dehydrate_ordered_node_into_tx(
                    child, alg, reader, tx, written,
                )?);
            }
        }
        let bytes = node.encode_inline_pa3b(alg, &child_hashes)?;
        let h = hash_node_block_body(alg, NodeKind::Bucket, RedactionMode::None, &bytes[4..])?;
        let _ = node.hash_cache.set((alg.algorithm_id(), h));
        if !written.contains(&h)
            && !reader
                .contains(&h)
                .map_err(|e| ArcError::Store(e.to_string()))?
        {
            tx.put_block(BorrowedBlock::new(h, &bytes))
                .map_err(|e| ArcError::Store(e.to_string()))?;
            written.insert(h);
        }
        return Ok(h);
    }

    let (h, maybe_shallow) = node.root_hash_and_shallow(alg)?;
    if written.contains(&h)
        || reader
            .contains(&h)
            .map_err(|e| ArcError::Store(e.to_string()))?
    {
        return Ok(h);
    }
    for child in node.children.iter().flatten() {
        dehydrate_ordered_node_into_tx(child, alg, reader, tx, written)?;
    }
    let shallow = match maybe_shallow {
        Some(s) => s,
        None => node.to_shallow_proto_node(alg)?,
    };
    let out = dehydrate_into_tx(&ProtoArc::from_node(shallow), alg, reader, tx)?;
    written.insert(out);
    Ok(out)
}

/// Single-guard bottom-up dehydration into `CasArena`:
/// - Untouched subtrees with a cached `TreeHash` short-circuit via `guard.try_existing(h)` in O(1).
/// - Dirty inline-value buckets encode directly via zero-alloc `OrderedNodeView` (no `BTreeMap`,
///   no `ProtoNode`), pass child `Option<SlotId>` directly from recursion (zero redundant child
///   lookups!), and commit atomically under ONE `ForkWriteGuard` for the entire fork!
fn dehydrate_ordered_node_with_guard<S: SnapshotView, B: CasSlabBacking>(
    node: &OrderedNode,
    guard: &mut ForkWriteGuard<'_, S, B>,
    alg: &dyn HasherAlg,
) -> Result<(TreeHash, Option<SlotId>), CasError> {
    if let Some(&(cached_alg, h)) = node.hash_cache.get()
        && cached_alg == alg.algorithm_id()
        && let Some(slot_opt) = guard.try_existing(h)?
    {
        return Ok((h, slot_opt));
    }

    if node.is_inline_value() {
        let mut child_hashes: [Option<TreeHash>; 16] = [None; 16];
        let mut eph_children = [SlotId {
            index: 0,
            generation: 0,
        }; 16];
        let mut eph_len = 0usize;
        for (nibble, child_opt) in node.children.iter().enumerate() {
            if let Some(child) = child_opt {
                let (ch, cslot) = dehydrate_ordered_node_with_guard(child, guard, alg)?;
                child_hashes[nibble] = Some(ch);
                if let Some(sid) = cslot {
                    eph_children[eph_len] = sid;
                    eph_len += 1;
                }
            }
        }
        let bytes = node.encode_inline_pa3b(alg, &child_hashes)?;
        let h = hash_node_block_body(alg, NodeKind::Bucket, RedactionMode::None, &bytes[4..])
            .map_err(ArcError::from)?;
        let _ = node.hash_cache.set((alg.algorithm_id(), h));
        if let Some(slot_opt) = guard.try_existing(h)? {
            return Ok((h, slot_opt));
        }
        let sid = guard.insert_staged(h, &bytes, &eph_children[..eph_len])?;
        return Ok((h, Some(sid)));
    }

    // Fallback for values exceeding `inline_bytes_threshold` (chunked leaf tree).
    let (h, maybe_shallow) = node.root_hash_and_shallow(alg)?;
    if let Some(slot_opt) = guard.try_existing(h)? {
        return Ok((h, slot_opt));
    }
    for child in node.children.iter().flatten() {
        let _ = dehydrate_ordered_node_with_guard(child, guard, alg)?;
    }
    let shallow = match maybe_shallow {
        Some(s) => s,
        None => node.to_shallow_proto_node(alg)?,
    };
    let out = guard.dehydrate_node(&shallow, alg)?;
    let slot_opt = guard.try_existing(out)?.flatten();
    Ok((out, slot_opt))
}

/// Persistent, copy-on-write 1D ordered map backed by canonical `ProtoNode` (`PA3B`) 16-way
/// nibble-radix buckets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrderedProtoMap {
    root: Option<Arc<OrderedNode>>,
    len: usize,
}

impl OrderedProtoMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return a new COW map with `key -> value` inserted or updated in `O(depth)`.
    pub fn insert(&self, key: &[u8], value: impl Into<Bytes>) -> Self {
        let value = value.into();
        let mut stack_buf = [0u8; 64];
        let heap_buf;
        let nibbles: &[u8] = if key.len() <= 32 {
            bytes_to_nibbles_into(key, &mut stack_buf[..key.len() * 2]);
            &stack_buf[..key.len() * 2]
        } else {
            heap_buf = bytes_to_nibbles(key);
            &heap_buf
        };
        let (next_root, inserted_new) = match &self.root {
            None => (Arc::new(OrderedNode::leaf(nibbles.to_vec(), value)), true),
            Some(node) => insert_node(node, nibbles, value),
        };
        Self {
            root: Some(next_root),
            len: self.len + usize::from(inserted_new),
        }
    }

    /// Return a new COW map with `key` removed (or an unchanged clone if absent).
    pub fn remove(&self, key: &[u8]) -> Self {
        let Some(root) = &self.root else {
            return self.clone();
        };
        let nibbles = bytes_to_nibbles(key);
        let (next_root, removed) = remove_node(root, &nibbles);
        if !removed {
            return self.clone();
        }
        Self {
            root: next_root,
            len: self.len - 1,
        }
    }

    /// Materialize this ordered map as a canonical [`ProtoArc`] (`NodeKind::Bucket` tree).
    pub fn to_proto_arc(&self) -> ProtoArc {
        let root_node = match &self.root {
            Some(n) => n.to_proto_node(),
            None => Arc::new(ProtoNode::new_with_kind(
                NodeKind::Bucket,
                RedactionMode::None,
                BTreeMap::new(),
                Vec::new(),
            )),
        };
        ProtoArc::from_node(root_node)
    }

    /// Reconstruct an [`OrderedProtoMap`] from a fully hydrated [`ProtoArc`].
    pub fn from_proto_arc(arc: &ProtoArc) -> Result<Self, ArcError> {
        let node = OrderedNode::from_proto_node(arc.root())?;
        if node.is_empty_node() {
            return Ok(Self::new());
        }
        let len = count_entries(&node);
        Ok(Self {
            root: Some(Arc::new(node)),
            len,
        })
    }

    /// Compute the canonical [`TreeHash`] root under any [`HasherAlg`] (SHA-256, BLAKE3,
    /// Keccak-256).
    pub fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        match &self.root {
            Some(n) => n.root_hash(alg),
            None => ProtoNode::new_with_kind(
                NodeKind::Bucket,
                RedactionMode::None,
                BTreeMap::new(),
                Vec::new(),
            )
            .hash_for(alg),
        }
    }

    /// Dehydrate this map directly into an open [`WriteTransaction`], short-circuiting untouched
    /// subtrees via cached 32-byte hashes without retaining a hot `ProtoNode` tree mirror.
    pub fn dehydrate_into_tx<R, Tx>(
        &self,
        alg: &dyn HasherAlg,
        reader: &R,
        tx: &mut Tx,
    ) -> Result<TreeHash, ArcError>
    where
        R: BlockReader + ?Sized,
        Tx: WriteTransaction + ?Sized,
    {
        let Some(root) = &self.root else {
            let empty = ProtoArc::from_node(Arc::new(ProtoNode::new_with_kind(
                NodeKind::Bucket,
                RedactionMode::None,
                BTreeMap::new(),
                Vec::new(),
            )));
            return dehydrate_into_tx(&empty, alg, reader, tx);
        };
        let mut written = HashSet::new();
        dehydrate_ordered_node_into_tx(root, alg, reader, tx, &mut written)
    }

    /// Dehydrate this map bottom-up directly into a speculative [`ForkHandle`] in
    /// `O(|dirty| * depth)`, short-circuiting untouched subtrees via a single fork write guard
    /// without allocating `BTreeMap` / `ProtoNode` mirrors.
    pub fn dehydrate_into_fork<S: SnapshotView, B: CasSlabBacking>(
        &self,
        fh: &mut ForkHandle<S, B>,
        alg: &dyn HasherAlg,
    ) -> Result<TreeHash, CasError> {
        let Some(root) = &self.root else {
            let empty = ProtoArc::from_node(Arc::new(ProtoNode::new_with_kind(
                NodeKind::Bucket,
                RedactionMode::None,
                BTreeMap::new(),
                Vec::new(),
            )));
            return fh.dehydrate(&empty, alg);
        };
        let mut guard = ForkWriteGuard::new(fh);
        let (top, _) = dehydrate_ordered_node_with_guard(root, &mut guard, alg)?;
        guard.commit();
        fh.record_root(top);
        Ok(top)
    }

    /// Hydrate an [`OrderedProtoMap`] from any [`BlockReader`] (such as a `SnapshotView`).
    pub fn hydrate_from_reader<R: BlockReader + ?Sized>(
        root: TreeHash,
        alg: &dyn HasherAlg,
        reader: &R,
        opts: &DecodeOptions,
    ) -> Result<Self, ArcError> {
        let ro = ReaderAsBlockStore(reader);
        let cold_arc = ProtoArc::from_cold_with_alg_and_config(
            root,
            alg,
            &ro,
            opts,
            provisional_chunk_config(),
            RedactionMode::None,
        )?;
        let hydrated_node = hydrate_bucket_recursive(cold_arc.root(), alg, &ro, opts)?;
        let arc = ProtoArc::from_node(hydrated_node);
        Self::from_proto_arc(&arc)
    }

    /// Construct a self-contained cryptographic range proof for `[start, end)` under `alg`.
    pub fn prove_range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
        alg: &dyn HasherAlg,
    ) -> Result<OrderedRangeProof, ArcError> {
        let start_n = bound_to_nibbles(start);
        let end_n = bound_to_nibbles(end);

        // Compute exact predecessor before `start` and successor after `end` so boundary paths are
        // included in the proof tree!
        let left_boundary = match start {
            Bound::Included(k) => self.predecessor(k)?.map(|(bk, _)| bytes_to_nibbles(&bk)),
            Bound::Excluded(k) => {
                if self.get(k)?.is_some() {
                    Some(bytes_to_nibbles(k))
                } else {
                    self.predecessor(k)?.map(|(bk, _)| bytes_to_nibbles(&bk))
                }
            }
            Bound::Unbounded => None,
        };
        let right_boundary = match end {
            Bound::Excluded(k) => self.lower_bound(k)?.map(|(bk, _)| bytes_to_nibbles(&bk)),
            Bound::Included(k) => self.upper_bound(k)?.map(|(bk, _)| bytes_to_nibbles(&bk)),
            Bound::Unbounded => None,
        };

        let root_proof = match &self.root {
            None => OrderedProofNode::Empty,
            Some(node) => build_range_proof_node(
                node,
                &[],
                start_n.as_ref(),
                end_n.as_ref(),
                left_boundary.as_deref(),
                right_boundary.as_deref(),
                alg,
            )?,
        };

        Ok(OrderedRangeProof { root: root_proof })
    }
}

impl OrderedMapView for OrderedProtoMap {
    type Error = ArcError;

    fn get(&self, key: &[u8]) -> Result<Option<Bytes>, ArcError> {
        let Some(root) = &self.root else {
            return Ok(None);
        };
        let mut stack_buf = [0u8; 64];
        if key.len() <= 32 {
            bytes_to_nibbles_into(key, &mut stack_buf[..key.len() * 2]);
            return Ok(get_node(root, &stack_buf[..key.len() * 2]));
        }
        let nibbles = bytes_to_nibbles(key);
        Ok(get_node(root, &nibbles))
    }

    fn lower_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let Some(root) = &self.root else {
            return Ok(None);
        };
        let target = bytes_to_nibbles(key);
        let mut path = Vec::new();
        Ok(find_lower_bound(root, &target, &mut path, true))
    }

    fn upper_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let Some(root) = &self.root else {
            return Ok(None);
        };
        let target = bytes_to_nibbles(key);
        let mut path = Vec::new();
        Ok(find_lower_bound(root, &target, &mut path, false))
    }

    fn predecessor(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let Some(root) = &self.root else {
            return Ok(None);
        };
        let target = bytes_to_nibbles(key);
        let mut path = Vec::new();
        Ok(find_predecessor(root, &target, &mut path))
    }

    fn range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, ArcError> {
        let Some(root) = &self.root else {
            return Ok(Vec::new());
        };
        let start_n = bound_to_nibbles(start);
        let end_n = bound_to_nibbles(end);
        let mut out = Vec::new();
        let mut path = Vec::new();
        collect_range(root, &mut path, start_n.as_ref(), end_n.as_ref(), &mut out);
        Ok(out)
    }

    fn prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Bytes)>, ArcError> {
        if prefix.is_empty() {
            return self.range(Bound::Unbounded, Bound::Unbounded);
        }
        match next_prefix_bound(prefix) {
            Some(upper) => self.range(Bound::Included(prefix), Bound::Excluded(&upper)),
            None => self.range(Bound::Included(prefix), Bound::Unbounded),
        }
    }
}

/// Compute the exclusive upper bound for a byte prefix scan (`None` if all bytes are `0xFF`).
pub fn next_prefix_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last < u8::MAX {
            upper.push(last + 1);
            return Some(upper);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Verifiable Range Proofs (`OrderedRangeProof` + `verify_ordered_range_proof`)
// ---------------------------------------------------------------------------

/// Self-contained Merkle inclusion + completeness proof for an [`OrderedProtoMap`] range query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderedRangeProof {
    pub root: OrderedProofNode,
}

/// Node in a pruned [`OrderedRangeProof`] tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderedProofNode {
    /// Empty map root.
    Empty,
    /// Collapsed sibling subtree outside the queried range (verified by its `TreeHash`).
    Stub(TreeHash),
    /// Expanded bucket node along the range or boundary paths.
    Branch {
        prefix: Vec<u8>,
        value: Option<Bytes>,
        children: Vec<(u8, OrderedProofNode)>,
    },
}

/// Verify an [`OrderedRangeProof`] against `expected_root` for `[start, end)` under `alg`,
/// returning the authenticated, ascending key-value pairs inside `[start, end)`.
///
/// Checks both cryptographic root equality AND completeness (rejecting any proof that collapses
/// a subtree intersecting `[start, end)` into a `Stub`).
pub fn verify_ordered_range_proof(
    expected_root: TreeHash,
    start: Bound<&[u8]>,
    end: Bound<&[u8]>,
    proof: &OrderedRangeProof,
    alg: &dyn HasherAlg,
) -> Result<Vec<(Vec<u8>, Bytes)>, ArcError> {
    let start_n = bound_to_nibbles(start);
    let end_n = bound_to_nibbles(end);

    let (computed_root, entries) = match &proof.root {
        OrderedProofNode::Empty => {
            let empty = ProtoNode::new_with_kind(
                NodeKind::Bucket,
                RedactionMode::None,
                BTreeMap::new(),
                Vec::new(),
            );
            (empty.hash_for(alg)?, Vec::new())
        }
        node => {
            let mut entries = Vec::new();
            let mut path = Vec::new();
            let h = verify_proof_node(
                node,
                &mut path,
                start_n.as_ref(),
                end_n.as_ref(),
                alg,
                &mut entries,
            )?;
            (h, entries)
        }
    };

    if computed_root != expected_root {
        return Err(ArcError::CorruptBlock {
            expected: expected_root,
            actual: computed_root,
        });
    }
    Ok(entries)
}

fn verify_proof_node(
    node: &OrderedProofNode,
    path: &mut Vec<u8>,
    start: Bound<&Vec<u8>>,
    end: Bound<&Vec<u8>>,
    alg: &dyn HasherAlg,
    out: &mut Vec<(Vec<u8>, Bytes)>,
) -> Result<TreeHash, ArcError> {
    match node {
        OrderedProofNode::Empty => Err(ArcError::DecodeBlock(
            "unexpected Empty inside non-root proof node".into(),
        )),
        OrderedProofNode::Stub(h) => {
            // Completeness check: a collapsed subtree at `path` MUST be strictly disjoint from
            // `[start, end)`.
            if subtree_intersects_range(path, start, end) {
                return Err(ArcError::DecodeBlock(
                    "incomplete ordered range proof: Stub intersects queried range".into(),
                ));
            }
            Ok(*h)
        }
        OrderedProofNode::Branch {
            prefix,
            value,
            children,
        } => {
            let saved = path.len();
            path.extend_from_slice(prefix);

            if let Some(val) = value
                && key_in_range(path, start, end)
            {
                out.push((nibbles_to_bytes(path)?, val.clone()));
            }

            let mut fields = BTreeMap::new();
            if !prefix.is_empty() {
                fields.insert(
                    FIELD_PATH_NIBBLES,
                    FieldValue::Bytes(Bytes::from(pack_nibbles(prefix))),
                );
            }
            if let Some(val) = value {
                fields.insert(FIELD_VALUE, FieldValue::Bytes(val.clone()));
            }

            let mut prev_nibble: Option<u8> = None;
            for (nibble, child) in children {
                if *nibble >= 16 || prev_nibble.is_some_and(|p| *nibble <= p) {
                    return Err(ArcError::DecodeBlock(
                        "non-canonical child nibble order in OrderedRangeProof".into(),
                    ));
                }
                prev_nibble = Some(*nibble);

                path.push(*nibble);
                let child_hash = verify_proof_node(child, path, start, end, alg, out)?;
                path.pop();
                fields.insert(
                    FIELD_CHILD_BASE + *nibble as u32,
                    FieldValue::Message(NodeRef::cold(child_hash)),
                );
            }

            path.truncate(saved);
            let proto_node =
                ProtoNode::new_with_kind(NodeKind::Bucket, RedactionMode::None, fields, Vec::new());
            proto_node.hash_for(alg)
        }
    }
}

fn build_range_proof_node(
    node: &OrderedNode,
    parent_path: &[u8],
    start: Bound<&Vec<u8>>,
    end: Bound<&Vec<u8>>,
    left_boundary: Option<&[u8]>,
    right_boundary: Option<&[u8]>,
    alg: &dyn HasherAlg,
) -> Result<OrderedProofNode, ArcError> {
    let mut cur_path = Vec::with_capacity(parent_path.len() + node.prefix.len());
    cur_path.extend_from_slice(parent_path);
    cur_path.extend_from_slice(&node.prefix);

    let need_expand = subtree_intersects_range(&cur_path, start, end)
        || left_boundary.is_some_and(|b| b.starts_with(&cur_path))
        || right_boundary.is_some_and(|b| b.starts_with(&cur_path));

    if !need_expand {
        let h = node.root_hash(alg)?;
        return Ok(OrderedProofNode::Stub(h));
    }

    let mut children = Vec::new();
    for (nibble, child_opt) in node.children.iter().enumerate() {
        if let Some(child) = child_opt {
            let mut child_path = Vec::with_capacity(cur_path.len() + 1);
            child_path.extend_from_slice(&cur_path);
            child_path.push(nibble as u8);
            let cproof = build_range_proof_node(
                child,
                &child_path,
                start,
                end,
                left_boundary,
                right_boundary,
                alg,
            )?;
            children.push((nibble as u8, cproof));
        }
    }

    Ok(OrderedProofNode::Branch {
        prefix: node.prefix.clone(),
        value: node.value.clone(),
        children,
    })
}

// ---------------------------------------------------------------------------
// Internal Nibble-Radix Algorithms (Exact Lexicographic Order)
// ---------------------------------------------------------------------------

fn bytes_to_nibbles_into(bytes: &[u8], out: &mut [u8]) {
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = b >> 4;
        out[i * 2 + 1] = b & 0x0F;
    }
}

fn bytes_to_nibbles(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; bytes.len() * 2];
    bytes_to_nibbles_into(bytes, &mut out);
    out
}

fn nibbles_to_bytes(nibbles: &[u8]) -> Result<Vec<u8>, ArcError> {
    if !nibbles.len().is_multiple_of(2) {
        return Err(ArcError::DecodeBlock(
            "odd nibble count in OrderedProtoMap key".into(),
        ));
    }
    let mut out = Vec::with_capacity(nibbles.len() / 2);
    for &[hi, lo] in nibbles.as_chunks::<2>().0 {
        out.push((hi << 4) | (lo & 0x0F));
    }
    Ok(out)
}

fn pack_nibbles_into(nibbles: &[u8], out: &mut [u8]) {
    let len = nibbles.len() as u16;
    let be = len.to_be_bytes();
    out[0] = be[0];
    out[1] = be[1];
    for (idx, chunk) in nibbles.chunks(2).enumerate() {
        let hi = chunk[0] & 0x0F;
        let lo = if chunk.len() == 2 { chunk[1] & 0x0F } else { 0 };
        out[2 + idx] = (hi << 4) | lo;
    }
}

fn pack_nibbles(nibbles: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 2 + nibbles.len().div_ceil(2)];
    pack_nibbles_into(nibbles, &mut out);
    out
}

fn unpack_nibbles(raw: &[u8]) -> Result<Vec<u8>, ArcError> {
    if raw.len() < 2 {
        return Err(ArcError::DecodeBlock("truncated packed nibbles".into()));
    }
    let count = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let body = &raw[2..];
    if body.len() != count.div_ceil(2) {
        return Err(ArcError::DecodeBlock(
            "packed nibble byte length mismatch".into(),
        ));
    }
    let mut out = Vec::with_capacity(count);
    for &b in body {
        if out.len() < count {
            out.push(b >> 4);
        }
        if out.len() < count {
            out.push(b & 0x0F);
        }
    }
    Ok(out)
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn insert_node(node: &Arc<OrderedNode>, key: &[u8], value: Bytes) -> (Arc<OrderedNode>, bool) {
    let cpl = common_prefix_len(&node.prefix, key);
    if cpl < node.prefix.len() {
        // Split compressed prefix at `cpl`.
        let mut parent = OrderedNode {
            prefix: node.prefix[..cpl].to_vec(),
            value: None,
            children: std::array::from_fn(|_| None),
            hash_cache: OnceLock::new(),
        };
        let old_nibble = node.prefix[cpl];
        let mut shifted_old = (**node).clone();
        shifted_old.prefix = node.prefix[cpl + 1..].to_vec();
        parent.children[old_nibble as usize] = Some(Arc::new(shifted_old));

        if cpl == key.len() {
            parent.value = Some(value);
        } else {
            let new_nibble = key[cpl];
            parent.children[new_nibble as usize] =
                Some(Arc::new(OrderedNode::leaf(key[cpl + 1..].to_vec(), value)));
        }
        return (Arc::new(parent), true);
    }

    // `node.prefix` is a full prefix of `key`.
    let mut next = (**node).clone();
    if cpl == key.len() {
        let was_new = next.value.is_none();
        next.value = Some(value);
        return (Arc::new(next), was_new);
    }

    let nibble = key[cpl] as usize;
    let rest = &key[cpl + 1..];
    let (new_child, was_new) = match &next.children[nibble] {
        None => (Arc::new(OrderedNode::leaf(rest.to_vec(), value)), true),
        Some(child) => insert_node(child, rest, value),
    };
    next.children[nibble] = Some(new_child);
    (Arc::new(next), was_new)
}

fn remove_node(node: &Arc<OrderedNode>, key: &[u8]) -> (Option<Arc<OrderedNode>>, bool) {
    let cpl = common_prefix_len(&node.prefix, key);
    if cpl < node.prefix.len() {
        return (Some(Arc::clone(node)), false);
    }
    let mut next = (**node).clone();
    if cpl == key.len() {
        if next.value.is_none() {
            return (Some(Arc::clone(node)), false);
        }
        next.value = None;
    } else {
        let nibble = key[cpl] as usize;
        let Some(child) = &next.children[nibble] else {
            return (Some(Arc::clone(node)), false);
        };
        let (new_child, removed) = remove_node(child, &key[cpl + 1..]);
        if !removed {
            return (Some(Arc::clone(node)), false);
        }
        next.children[nibble] = new_child;
    }

    // Path compression cleanup: collapse 0-value 1-child node into its sole child.
    if next.is_empty_node() {
        return (None, true);
    }
    if next.value.is_none()
        && next.child_count() == 1
        && let Some((nibble, child)) = next
            .children
            .iter()
            .enumerate()
            .find_map(|(i, c)| c.as_ref().map(|arc| (i as u8, arc)))
    {
        let mut merged = (**child).clone();
        let mut new_prefix = next.prefix;
        new_prefix.push(nibble);
        new_prefix.extend_from_slice(&merged.prefix);
        merged.prefix = new_prefix;
        return (Some(Arc::new(merged)), true);
    }

    (Some(Arc::new(next)), true)
}

fn get_node(node: &OrderedNode, key: &[u8]) -> Option<Bytes> {
    if !key.starts_with(&node.prefix) {
        return None;
    }
    let rest = &key[node.prefix.len()..];
    if rest.is_empty() {
        return node.value.clone();
    }
    let child = node.children[rest[0] as usize].as_ref()?;
    get_node(child, &rest[1..])
}

fn leftmost(node: &OrderedNode, path: &mut Vec<u8>) -> Option<(Vec<u8>, Bytes)> {
    let saved = path.len();
    path.extend_from_slice(&node.prefix);
    if let Some(val) = &node.value {
        let key = nibbles_to_bytes(path).ok()?;
        path.truncate(saved);
        return Some((key, val.clone()));
    }
    for (nibble, child_opt) in node.children.iter().enumerate() {
        if let Some(child) = child_opt {
            path.push(nibble as u8);
            if let Some(found) = leftmost(child, path) {
                path.truncate(saved);
                return Some(found);
            }
            path.pop();
        }
    }
    path.truncate(saved);
    None
}

fn rightmost(node: &OrderedNode, path: &mut Vec<u8>) -> Option<(Vec<u8>, Bytes)> {
    let saved = path.len();
    path.extend_from_slice(&node.prefix);
    for (nibble, child_opt) in node.children.iter().enumerate().rev() {
        if let Some(child) = child_opt {
            path.push(nibble as u8);
            if let Some(found) = rightmost(child, path) {
                path.truncate(saved);
                return Some(found);
            }
            path.pop();
        }
    }
    if let Some(val) = &node.value {
        let key = nibbles_to_bytes(path).ok()?;
        path.truncate(saved);
        return Some((key, val.clone()));
    }
    path.truncate(saved);
    None
}

/// Find first key `>= target` (if `inclusive`) or `> target` (if `!inclusive`).
fn find_lower_bound(
    node: &OrderedNode,
    target: &[u8],
    path: &mut Vec<u8>,
    inclusive: bool,
) -> Option<(Vec<u8>, Bytes)> {
    let saved = path.len();
    let cpl = common_prefix_len(&node.prefix, target);

    if cpl < node.prefix.len() {
        if cpl == target.len() || node.prefix[cpl] > target[cpl] {
            // Entire subtree is strictly greater than `target` -> return its leftmost entry.
            return leftmost(node, path);
        } else {
            // Entire subtree is strictly less than `target`.
            return None;
        }
    }

    // `node.prefix` is a full prefix of `target`.
    path.extend_from_slice(&node.prefix);
    let rest = &target[cpl..];

    if rest.is_empty() {
        if inclusive && let Some(val) = &node.value {
            let key = nibbles_to_bytes(path).ok()?;
            path.truncate(saved);
            return Some((key, val.clone()));
        }
        // Any child is strictly greater than `target`.
        for (nibble, child_opt) in node.children.iter().enumerate() {
            if let Some(child) = child_opt {
                path.push(nibble as u8);
                if let Some(found) = leftmost(child, path) {
                    path.truncate(saved);
                    return Some(found);
                }
                path.pop();
            }
        }
        path.truncate(saved);
        return None;
    }

    let target_nibble = rest[0] as usize;
    if let Some(child) = &node.children[target_nibble] {
        path.push(rest[0]);
        if let Some(found) = find_lower_bound(child, &rest[1..], path, inclusive) {
            path.truncate(saved);
            return Some(found);
        }
        path.pop();
    }
    for (nibble, child_opt) in node.children.iter().enumerate().skip(target_nibble + 1) {
        if let Some(child) = child_opt {
            path.push(nibble as u8);
            if let Some(found) = leftmost(child, path) {
                path.truncate(saved);
                return Some(found);
            }
            path.pop();
        }
    }

    path.truncate(saved);
    None
}

/// Find greatest key strictly `< target`.
fn find_predecessor(
    node: &OrderedNode,
    target: &[u8],
    path: &mut Vec<u8>,
) -> Option<(Vec<u8>, Bytes)> {
    let saved = path.len();
    let cpl = common_prefix_len(&node.prefix, target);

    if cpl < node.prefix.len() {
        if cpl < target.len() && node.prefix[cpl] < target[cpl] {
            // Entire subtree is strictly less than `target` -> return its rightmost entry.
            return rightmost(node, path);
        } else {
            // Entire subtree is >= `target`.
            return None;
        }
    }

    path.extend_from_slice(&node.prefix);
    let rest = &target[cpl..];
    if rest.is_empty() {
        // Exact match at `node` (and all children are > `target`), so nothing here is `< target`.
        path.truncate(saved);
        return None;
    }

    let target_nibble = rest[0] as usize;
    if let Some(child) = &node.children[target_nibble] {
        path.push(rest[0]);
        if let Some(found) = find_predecessor(child, &rest[1..], path) {
            path.truncate(saved);
            return Some(found);
        }
        path.pop();
    }
    for nibble in (0..target_nibble).rev() {
        if let Some(child) = &node.children[nibble] {
            path.push(nibble as u8);
            if let Some(found) = rightmost(child, path) {
                path.truncate(saved);
                return Some(found);
            }
            path.pop();
        }
    }
    if let Some(val) = &node.value {
        let key = nibbles_to_bytes(path).ok()?;
        path.truncate(saved);
        return Some((key, val.clone()));
    }

    path.truncate(saved);
    None
}

fn bound_to_nibbles(bound: Bound<&[u8]>) -> Bound<Vec<u8>> {
    match bound {
        Bound::Included(k) => Bound::Included(bytes_to_nibbles(k)),
        Bound::Excluded(k) => Bound::Excluded(bytes_to_nibbles(k)),
        Bound::Unbounded => Bound::Unbounded,
    }
}

fn key_in_range(key: &[u8], start: Bound<&Vec<u8>>, end: Bound<&Vec<u8>>) -> bool {
    let ge_start = match start {
        Bound::Unbounded => true,
        Bound::Included(s) => key >= s.as_slice(),
        Bound::Excluded(s) => key > s.as_slice(),
    };
    let le_end = match end {
        Bound::Unbounded => true,
        Bound::Included(e) => key <= e.as_slice(),
        Bound::Excluded(e) => key < e.as_slice(),
    };
    ge_start && le_end
}

/// Conservative exact check: could ANY key starting with nibble prefix `prefix` fall in `[start, end]`?
fn subtree_intersects_range(prefix: &[u8], start: Bound<&Vec<u8>>, end: Bound<&Vec<u8>>) -> bool {
    // Check if every key in `prefix*` is strictly < `start`.
    match start {
        Bound::Unbounded => {}
        Bound::Included(s) | Bound::Excluded(s) => {
            let cmp_len = prefix.len().min(s.len());
            if prefix[..cmp_len] < s[..cmp_len] {
                return false;
            }
        }
    }
    // Check if every key in `prefix*` is strictly > `end` (or >= `end` when excluded).
    match end {
        Bound::Unbounded => {}
        Bound::Included(e) => {
            let cmp_len = prefix.len().min(e.len());
            if prefix[..cmp_len] > e[..cmp_len] {
                return false;
            }
            if prefix.len() > e.len() && prefix[..e.len()] == e[..] {
                return false;
            }
        }
        Bound::Excluded(e) => {
            let cmp_len = prefix.len().min(e.len());
            if prefix[..cmp_len] > e[..cmp_len] {
                return false;
            }
            if prefix.len() >= e.len() && prefix[..e.len()] == e[..] {
                return false;
            }
        }
    }
    true
}

fn collect_range(
    node: &OrderedNode,
    path: &mut Vec<u8>,
    start: Bound<&Vec<u8>>,
    end: Bound<&Vec<u8>>,
    out: &mut Vec<(Vec<u8>, Bytes)>,
) {
    let saved = path.len();
    path.extend_from_slice(&node.prefix);
    if !subtree_intersects_range(path, start, end) {
        path.truncate(saved);
        return;
    }

    if let Some(val) = &node.value
        && key_in_range(path, start, end)
        && let Ok(key) = nibbles_to_bytes(path)
    {
        out.push((key, val.clone()));
    }

    for (nibble, child_opt) in node.children.iter().enumerate() {
        if let Some(child) = child_opt {
            path.push(nibble as u8);
            collect_range(child, path, start, end, out);
            path.pop();
        }
    }

    path.truncate(saved);
}

fn count_entries(node: &OrderedNode) -> usize {
    let mut n = usize::from(node.value.is_some());
    for child in node.children.iter().flatten() {
        n += count_entries(child);
    }
    n
}

fn hydrate_bucket_recursive<S: BlockStore + ?Sized>(
    node: &ProtoNode,
    alg: &dyn HasherAlg,
    store: &S,
    opts: &DecodeOptions,
) -> Result<Arc<ProtoNode>, ArcError> {
    let mut fields = BTreeMap::new();
    for (&fnum, fv) in node.fields() {
        let hydrated = match fv {
            FieldValue::ColdBytes(cold) => {
                let target =
                    cold.get(alg.algorithm_id())
                        .ok_or(ArcError::MissingAlgorithmHash {
                            algorithm: alg.algorithm_id(),
                        })?;
                let b = crate::store::hydrate_bytes_from_store(target, alg, store, opts)?;
                FieldValue::Bytes(b)
            }
            FieldValue::Message(NodeRef::Cold(cold)) => {
                let target =
                    cold.get(alg.algorithm_id())
                        .ok_or(ArcError::MissingAlgorithmHash {
                            algorithm: alg.algorithm_id(),
                        })?;
                let child_arc = ProtoArc::from_cold_with_alg_and_config(
                    target,
                    alg,
                    store,
                    opts,
                    provisional_chunk_config(),
                    RedactionMode::None,
                )?;
                let child_hot = hydrate_bucket_recursive(child_arc.root(), alg, store, opts)?;
                FieldValue::Message(NodeRef::Hot(child_hot))
            }
            FieldValue::Message(NodeRef::Hot(child)) => {
                let child_hot = hydrate_bucket_recursive(child, alg, store, opts)?;
                FieldValue::Message(NodeRef::Hot(child_hot))
            }
            other => other.clone(),
        };
        fields.insert(fnum, hydrated);
    }
    Ok(Arc::new(ProtoNode::new_with_kind(
        node.kind(),
        node.mode(),
        fields,
        Vec::new(),
    )))
}

// ---------------------------------------------------------------------------
// Lazy Cold Traversal (`ColdOrderedView`) Over Any `BlockReader`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ColdBucket {
    prefix: Vec<u8>,
    value: Option<ColdBucketValue>,
    children: [Option<TreeHash>; 16],
}

#[derive(Clone, Debug)]
enum ColdBucketValue {
    Inline(Bytes),
    Cold(TreeHash),
}

/// Fail-closed, algorithm-agnostic decoder for canonical `PA3B` ordered bucket blocks.
///
/// Verifies the `PA3B` magic and (when `opts.verify_hash` is set) checks the block digest under
/// `alg` against `hash`, then tags every child and chunked-value digest with `alg.algorithm_id()`.
/// Fail-closed, zero-`BTreeMap`, zero-copy streaming decoder for canonical `PA3B` ordered bucket
/// blocks.
///
/// Verifies the `PA3B` magic, canonical ascending field order, zero unknown fields, exact EOF,
/// and (when `opts.verify_hash` is set) the block digest under `alg` against `hash`. Inline
/// values are sliced zero-copy directly from `raw` (`Bytes::slice_ref`), and every child and
/// chunked-value digest is tagged with `alg.algorithm_id()`.
fn decode_cold_pa3b_bucket<R: BlockReader + ?Sized>(
    hash: TreeHash,
    raw: &Bytes,
    alg: &dyn HasherAlg,
    reader: &R,
    opts: &DecodeOptions,
) -> Result<ColdBucket, ArcError> {
    let slice = raw.as_ref();
    if slice.len() < 4 || &slice[..4] != b"PA3B" {
        return Err(ArcError::DecodeBlock(format!(
            "expected PA3B magic for cold ordered bucket {hash}"
        )));
    }
    let mut cur = &slice[4..];
    if opts.verify_hash {
        let actual = hash_node_block_body(alg, NodeKind::Bucket, RedactionMode::None, cur)?;
        if actual != hash {
            return Err(ArcError::CorruptBlock {
                expected: hash,
                actual,
            });
        }
    }

    let field_count = rule_varint::read_varint_usize(&mut cur)
        .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
    if field_count > cur.len() {
        return Err(ArcError::DecodeBlock(format!(
            "PA3B field_count {field_count} exceeds remaining body in {hash}"
        )));
    }

    let alg_id = alg.algorithm_id();
    let mut prefix = Vec::new();
    let mut value = None;
    let mut children: [Option<TreeHash>; 16] = [None; 16];
    let mut prev_field: Option<u32> = None;

    for _ in 0..field_count {
        let fnum = rule_varint::read_varint_u32(&mut cur)
            .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
        if fnum == 0 || prev_field.is_some_and(|p| fnum <= p) {
            return Err(ArcError::DecodeBlock(format!(
                "non-canonical field order {fnum} in PA3B bucket {hash}"
            )));
        }
        prev_field = Some(fnum);
        if cur.is_empty() {
            return Err(ArcError::DecodeBlock(format!(
                "truncated field tag in PA3B bucket {hash}"
            )));
        }
        let tag =
            FieldKindTag::from_u8(cur[0]).map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
        cur = &cur[1..];

        match fnum {
            FIELD_PATH_NIBBLES => match tag {
                FieldKindTag::BytesInline => {
                    let len = rule_varint::read_varint_usize(&mut cur)
                        .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
                    if cur.len() < len {
                        return Err(ArcError::DecodeBlock(format!(
                            "truncated inline path in PA3B bucket {hash}"
                        )));
                    }
                    prefix = unpack_nibbles(&cur[..len])?;
                    cur = &cur[len..];
                }
                FieldKindTag::BytesTree => {
                    if cur.len() < 32 {
                        return Err(ArcError::DecodeBlock(format!(
                            "truncated cold path digest in PA3B bucket {hash}"
                        )));
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&cur[..32]);
                    cur = &cur[32..];
                    let target = TreeHash::with_algorithm_id(alg_id, arr);
                    let ro = ReaderAsBlockStore(reader);
                    let b = hydrate_bytes_from_store(target, alg, &ro, opts)?;
                    prefix = unpack_nibbles(&b)?;
                }
                other => {
                    return Err(ArcError::DecodeBlock(format!(
                        "unexpected cold ordered path tag: {other:?}"
                    )));
                }
            },
            FIELD_VALUE => match tag {
                FieldKindTag::BytesInline => {
                    let len = rule_varint::read_varint_usize(&mut cur)
                        .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
                    if cur.len() < len {
                        return Err(ArcError::DecodeBlock(format!(
                            "truncated inline value in PA3B bucket {hash}"
                        )));
                    }
                    let val_bytes = raw.slice_ref(&cur[..len]);
                    cur = &cur[len..];
                    value = Some(ColdBucketValue::Inline(val_bytes));
                }
                FieldKindTag::BytesTree => {
                    if cur.len() < 32 {
                        return Err(ArcError::DecodeBlock(format!(
                            "truncated cold value digest in PA3B bucket {hash}"
                        )));
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&cur[..32]);
                    cur = &cur[32..];
                    value = Some(ColdBucketValue::Cold(TreeHash::with_algorithm_id(
                        alg_id, arr,
                    )));
                }
                other => {
                    return Err(ArcError::DecodeBlock(format!(
                        "unexpected cold ordered value tag: {other:?}"
                    )));
                }
            },
            f if (FIELD_CHILD_BASE..FIELD_CHILD_BASE + 16).contains(&f) => {
                if tag != FieldKindTag::Message {
                    return Err(ArcError::DecodeBlock(format!(
                        "expected cold child bucket tag at field {f}, got {tag:?}"
                    )));
                }
                if cur.len() < 32 {
                    return Err(ArcError::DecodeBlock(format!(
                        "truncated child digest at field {f} in PA3B bucket {hash}"
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&cur[..32]);
                cur = &cur[32..];
                children[(f - FIELD_CHILD_BASE) as usize] =
                    Some(TreeHash::with_algorithm_id(alg_id, arr));
            }
            other => {
                return Err(ArcError::DecodeBlock(format!(
                    "unexpected field {other} in PA3B ordered bucket {hash}"
                )));
            }
        }
    }

    let unknown_count = rule_varint::read_varint_usize(&mut cur)
        .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
    if unknown_count != 0 || !cur.is_empty() {
        return Err(ArcError::DecodeBlock(format!(
            "unexpected unknown fields ({unknown_count}) or trailing bytes in PA3B bucket {hash}"
        )));
    }

    Ok(ColdBucket {
        prefix,
        value,
        children,
    })
}

/// Encode a canonical empty `PA3B` bucket block under `alg`.
fn encode_empty_pa3b(alg: &dyn HasherAlg) -> Result<(TreeHash, Bytes), ArcError> {
    let empty_children = [None; 16];
    let view = OrderedNodeView {
        packed_prefix: &[],
        value: None,
        child_hashes: &empty_children,
    };
    let cfg = provisional_chunk_config();
    let bytes = rule_encode_node_block_with(alg, &view, &cfg, RedactionMode::None)?;
    let hash = hash_node_block_body(alg, NodeKind::Bucket, RedactionMode::None, &bytes[4..])?;
    Ok((hash, Bytes::from(bytes)))
}

/// Encode a canonical `PA3B` bucket whose value is either inline or already a cold `BytesTree`
/// root hash, without re-reading cold values or child subtrees.
fn encode_cold_pa3b_node(
    prefix: &[u8],
    value: Option<&ColdBucketValue>,
    child_hashes: &[Option<TreeHash>; 16],
    alg: &dyn HasherAlg,
) -> Result<(TreeHash, Bytes), ArcError> {
    let cfg = provisional_chunk_config();
    let packed_len = if prefix.is_empty() {
        0
    } else {
        2 + prefix.len().div_ceil(2)
    };
    let inline_fits = packed_len <= cfg.inline_bytes_threshold
        && match value {
            None => true,
            Some(ColdBucketValue::Inline(b)) => b.len() <= cfg.inline_bytes_threshold,
            Some(ColdBucketValue::Cold(_)) => false,
        };
    if inline_fits {
        let mut stack_buf = [0u8; 66];
        let packed_vec;
        let packed_slice: &[u8] = if packed_len == 0 {
            &[]
        } else if packed_len <= stack_buf.len() {
            pack_nibbles_into(prefix, &mut stack_buf[..packed_len]);
            &stack_buf[..packed_len]
        } else {
            packed_vec = pack_nibbles(prefix);
            &packed_vec
        };
        let val_slice = match value {
            Some(ColdBucketValue::Inline(b)) => Some(b.as_ref()),
            _ => None,
        };
        let view = OrderedNodeView {
            packed_prefix: packed_slice,
            value: val_slice,
            child_hashes,
        };
        let bytes = rule_encode_node_block_with(alg, &view, &cfg, RedactionMode::None)?;
        let hash = hash_node_block_body(alg, NodeKind::Bucket, RedactionMode::None, &bytes[4..])?;
        return Ok((hash, Bytes::from(bytes)));
    }

    let mut fields = BTreeMap::new();
    if packed_len > 0 {
        fields.insert(
            FIELD_PATH_NIBBLES,
            FieldValue::Bytes(Bytes::from(pack_nibbles(prefix))),
        );
    }
    if let Some(v) = value {
        let fv = match v {
            ColdBucketValue::Inline(b) => FieldValue::Bytes(b.clone()),
            ColdBucketValue::Cold(h) => FieldValue::ColdBytes(ColdRef::single(*h)),
        };
        fields.insert(FIELD_VALUE, fv);
    }
    for (nibble, ch_opt) in child_hashes.iter().enumerate() {
        if let Some(ch) = ch_opt {
            fields.insert(
                FIELD_CHILD_BASE + nibble as u32,
                FieldValue::Message(NodeRef::cold(*ch)),
            );
        }
    }
    let node = ProtoNode::new_with_kind(NodeKind::Bucket, RedactionMode::None, fields, Vec::new());
    let hash = node.hash_for(alg)?;
    let bytes = encode_node_block_with(alg, &node)?;
    Ok((hash, Bytes::from(bytes)))
}

struct CachedColdBucket {
    bucket: Arc<ColdBucket>,
    verified: bool,
}

/// Thread-safe, bounded, content-addressed cache of decoded immutable `PA3B` ordered buckets.
///
/// Share one `Arc<OrderedBucketCache>` across snapshots and [`ColdOrderedView`] /
/// [`SnapshotOrderedView`] instances to avoid re-decoding and re-verifying immutable `PA3B` blocks
/// on repeated queries. Tracks per-entry digest verification state so an untrusted
/// (`verify_hash = true`) reader never trusts an unverified cached entry.
pub struct OrderedBucketCache {
    cap: usize,
    entries: std::sync::RwLock<std::collections::HashMap<TreeHash, CachedColdBucket>>,
}

impl std::fmt::Debug for OrderedBucketCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrderedBucketCache")
            .field("cap", &self.cap)
            .field("len", &self.len())
            .finish()
    }
}

impl Default for OrderedBucketCache {
    fn default() -> Self {
        Self::new()
    }
}

impl OrderedBucketCache {
    /// Create a shared bucket cache with the default capacity (4,096 decoded `PA3B` buckets).
    pub fn new() -> Self {
        Self::with_capacity(4_096)
    }

    /// Create a shared bucket cache bounded to `cap` entries (clamped to at least 1).
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: std::sync::RwLock::new(std::collections::HashMap::new()),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.entries.write() {
            g.clear();
        }
    }

    fn get(&self, hash: &TreeHash, require_verified: bool) -> Option<Arc<ColdBucket>> {
        let guard = self.entries.read().ok()?;
        let entry = guard.get(hash)?;
        if require_verified && !entry.verified {
            return None;
        }
        Some(Arc::clone(&entry.bucket))
    }

    fn insert(&self, hash: TreeHash, bucket: Arc<ColdBucket>, verified: bool) {
        if let Ok(mut guard) = self.entries.write() {
            if guard.len() >= self.cap && !guard.contains_key(&hash) {
                guard.clear();
            }
            guard.insert(hash, CachedColdBucket { bucket, verified });
        }
    }
}

/// Lazy, zero-full-hydration [`OrderedMapView`] walking canonical `PA3B` bucket blocks directly
/// from any [`BlockReader`] (`ProtectedSlabSnapshot`, `MemSnapshot`, `RedbSnapshot`, etc.).
///
/// Only the `O(log_16 N)` blocks along a queried path (or intersecting a queried range) are
/// fetched and decoded from the backing reader. Pass a shared [`OrderedBucketCache`] via
/// [`Self::with_cache`] to retain decoded immutable buckets across snapshots.
pub struct ColdOrderedView<'a, R: BlockReader + ?Sized> {
    root: TreeHash,
    alg: &'a dyn HasherAlg,
    reader: &'a R,
    opts: DecodeOptions,
    /// Shared or local bounded cache of decoded immutable `PA3B` buckets keyed by `TreeHash`.
    bucket_cache: Arc<OrderedBucketCache>,
}

const COLD_ORDERED_BUCKET_CACHE_CAP: usize = 1_024;

impl<'a, R: BlockReader + ?Sized> ColdOrderedView<'a, R> {
    pub fn new(root: TreeHash, alg: &'a dyn HasherAlg, reader: &'a R, opts: DecodeOptions) -> Self {
        Self::with_cache(
            root,
            alg,
            reader,
            opts,
            Arc::new(OrderedBucketCache::with_capacity(
                COLD_ORDERED_BUCKET_CACHE_CAP,
            )),
        )
    }

    /// Open a [`ColdOrderedView`] backed by a caller-owned shared [`OrderedBucketCache`].
    pub fn with_cache(
        root: TreeHash,
        alg: &'a dyn HasherAlg,
        reader: &'a R,
        opts: DecodeOptions,
        bucket_cache: Arc<OrderedBucketCache>,
    ) -> Self {
        Self {
            root,
            alg,
            reader,
            opts,
            bucket_cache,
        }
    }

    /// Construct a self-contained cryptographic range proof for `[start, end)` directly over the
    /// cold `PA3B` blocks without hydrating untouched sibling subtrees.
    pub fn prove_range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<OrderedRangeProof, ArcError> {
        let start_n = bound_to_nibbles(start);
        let end_n = bound_to_nibbles(end);

        let left_boundary = match start {
            Bound::Included(k) => self.predecessor(k)?.map(|(bk, _)| bytes_to_nibbles(&bk)),
            Bound::Excluded(k) => {
                if self.get(k)?.is_some() {
                    Some(bytes_to_nibbles(k))
                } else {
                    self.predecessor(k)?.map(|(bk, _)| bytes_to_nibbles(&bk))
                }
            }
            Bound::Unbounded => None,
        };
        let right_boundary = match end {
            Bound::Excluded(k) => self.lower_bound(k)?.map(|(bk, _)| bytes_to_nibbles(&bk)),
            Bound::Included(k) => self.upper_bound(k)?.map(|(bk, _)| bytes_to_nibbles(&bk)),
            Bound::Unbounded => None,
        };

        let root_bucket = self.load_bucket(self.root)?;
        if Self::is_empty_bucket(&root_bucket) {
            return Ok(OrderedRangeProof {
                root: OrderedProofNode::Empty,
            });
        }
        let root_proof = self.build_cold_range_proof_node(
            self.root,
            &[],
            start_n.as_ref(),
            end_n.as_ref(),
            left_boundary.as_deref(),
            right_boundary.as_deref(),
        )?;
        Ok(OrderedRangeProof { root: root_proof })
    }

    fn build_cold_range_proof_node(
        &self,
        hash: TreeHash,
        parent_path: &[u8],
        start: Bound<&Vec<u8>>,
        end: Bound<&Vec<u8>>,
        left_boundary: Option<&[u8]>,
        right_boundary: Option<&[u8]>,
    ) -> Result<OrderedProofNode, ArcError> {
        let bucket = self.load_bucket(hash)?;
        let mut cur_path = Vec::with_capacity(parent_path.len() + bucket.prefix.len());
        cur_path.extend_from_slice(parent_path);
        cur_path.extend_from_slice(&bucket.prefix);

        let need_expand = subtree_intersects_range(&cur_path, start, end)
            || left_boundary.is_some_and(|b| b.starts_with(&cur_path))
            || right_boundary.is_some_and(|b| b.starts_with(&cur_path));

        if !need_expand {
            return Ok(OrderedProofNode::Stub(hash));
        }

        let mut children = Vec::new();
        for (nibble, child_opt) in bucket.children.iter().enumerate() {
            if let Some(child_hash) = *child_opt {
                let mut child_path = Vec::with_capacity(cur_path.len() + 1);
                child_path.extend_from_slice(&cur_path);
                child_path.push(nibble as u8);
                let child_needed = subtree_intersects_range(&child_path, start, end)
                    || left_boundary.is_some_and(|b| b.starts_with(&child_path))
                    || right_boundary.is_some_and(|b| b.starts_with(&child_path));
                let cproof = if child_needed {
                    self.build_cold_range_proof_node(
                        child_hash,
                        &child_path,
                        start,
                        end,
                        left_boundary,
                        right_boundary,
                    )?
                } else {
                    OrderedProofNode::Stub(child_hash)
                };
                children.push((nibble as u8, cproof));
            }
        }

        let resolved_val = match &bucket.value {
            Some(v) => Some(self.resolve_value(v)?),
            None => None,
        };

        Ok(OrderedProofNode::Branch {
            prefix: bucket.prefix.clone(),
            value: resolved_val,
            children,
        })
    }

    fn load_bucket(&self, hash: TreeHash) -> Result<Arc<ColdBucket>, ArcError> {
        if let Some(cached) = self.bucket_cache.get(&hash, self.opts.verify_hash) {
            return Ok(cached);
        }
        let bytes = self
            .reader
            .get(&hash)
            .map_err(|e| ArcError::Store(e.to_string()))?
            .ok_or(ArcError::MissingBlock(hash))?;
        let bucket = Arc::new(decode_cold_pa3b_bucket(
            hash,
            &bytes,
            self.alg,
            self.reader,
            &self.opts,
        )?);
        self.bucket_cache
            .insert(hash, Arc::clone(&bucket), self.opts.verify_hash);
        Ok(bucket)
    }

    fn resolve_value(&self, val: &ColdBucketValue) -> Result<Bytes, ArcError> {
        match val {
            ColdBucketValue::Inline(b) => Ok(b.clone()),
            ColdBucketValue::Cold(hash) => {
                let ro = ReaderAsBlockStore(self.reader);
                hydrate_bytes_from_store(*hash, self.alg, &ro, &self.opts)
            }
        }
    }

    fn is_empty_bucket(b: &ColdBucket) -> bool {
        b.value.is_none() && b.children.iter().all(Option::is_none)
    }

    fn get_rec(&self, hash: TreeHash, key: &[u8]) -> Result<Option<Bytes>, ArcError> {
        let bucket = self.load_bucket(hash)?;
        if Self::is_empty_bucket(&bucket) || !key.starts_with(&bucket.prefix) {
            return Ok(None);
        }
        let rest = &key[bucket.prefix.len()..];
        if rest.is_empty() {
            return match &bucket.value {
                Some(v) => Ok(Some(self.resolve_value(v)?)),
                None => Ok(None),
            };
        }
        let Some(child_hash) = bucket.children[rest[0] as usize] else {
            return Ok(None);
        };
        self.get_rec(child_hash, &rest[1..])
    }

    fn leftmost(
        &self,
        hash: TreeHash,
        path: &mut Vec<u8>,
    ) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let bucket = self.load_bucket(hash)?;
        if Self::is_empty_bucket(&bucket) {
            return Ok(None);
        }
        let saved = path.len();
        path.extend_from_slice(&bucket.prefix);
        if let Some(val) = &bucket.value {
            let key = nibbles_to_bytes(path)?;
            let bytes = self.resolve_value(val)?;
            path.truncate(saved);
            return Ok(Some((key, bytes)));
        }
        for (nibble, child_opt) in bucket.children.iter().enumerate() {
            if let Some(child_hash) = *child_opt {
                path.push(nibble as u8);
                if let Some(found) = self.leftmost(child_hash, path)? {
                    path.truncate(saved);
                    return Ok(Some(found));
                }
                path.pop();
            }
        }
        path.truncate(saved);
        Ok(None)
    }

    fn rightmost(
        &self,
        hash: TreeHash,
        path: &mut Vec<u8>,
    ) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let bucket = self.load_bucket(hash)?;
        if Self::is_empty_bucket(&bucket) {
            return Ok(None);
        }
        let saved = path.len();
        path.extend_from_slice(&bucket.prefix);
        for (nibble, child_opt) in bucket.children.iter().enumerate().rev() {
            if let Some(child_hash) = *child_opt {
                path.push(nibble as u8);
                if let Some(found) = self.rightmost(child_hash, path)? {
                    path.truncate(saved);
                    return Ok(Some(found));
                }
                path.pop();
            }
        }
        if let Some(val) = &bucket.value {
            let key = nibbles_to_bytes(path)?;
            let bytes = self.resolve_value(val)?;
            path.truncate(saved);
            return Ok(Some((key, bytes)));
        }
        path.truncate(saved);
        Ok(None)
    }

    fn find_lower_bound(
        &self,
        hash: TreeHash,
        target: &[u8],
        path: &mut Vec<u8>,
        inclusive: bool,
    ) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let bucket = self.load_bucket(hash)?;
        if Self::is_empty_bucket(&bucket) {
            return Ok(None);
        }
        let saved = path.len();
        let cpl = common_prefix_len(&bucket.prefix, target);

        if cpl < bucket.prefix.len() {
            if cpl == target.len() || bucket.prefix[cpl] > target[cpl] {
                return self.leftmost(hash, path);
            }
            return Ok(None);
        }

        path.extend_from_slice(&bucket.prefix);
        let rest = &target[cpl..];
        if rest.is_empty() {
            if inclusive && let Some(val) = &bucket.value {
                let key = nibbles_to_bytes(path)?;
                let bytes = self.resolve_value(val)?;
                path.truncate(saved);
                return Ok(Some((key, bytes)));
            }
            for (nibble, child_opt) in bucket.children.iter().enumerate() {
                if let Some(child_hash) = *child_opt {
                    path.push(nibble as u8);
                    if let Some(found) = self.leftmost(child_hash, path)? {
                        path.truncate(saved);
                        return Ok(Some(found));
                    }
                    path.pop();
                }
            }
            path.truncate(saved);
            return Ok(None);
        }

        let target_nibble = rest[0] as usize;
        if let Some(child_hash) = bucket.children[target_nibble] {
            path.push(rest[0]);
            if let Some(found) = self.find_lower_bound(child_hash, &rest[1..], path, inclusive)? {
                path.truncate(saved);
                return Ok(Some(found));
            }
            path.pop();
        }
        for (nibble, child_opt) in bucket.children.iter().enumerate().skip(target_nibble + 1) {
            if let Some(child_hash) = *child_opt {
                path.push(nibble as u8);
                if let Some(found) = self.leftmost(child_hash, path)? {
                    path.truncate(saved);
                    return Ok(Some(found));
                }
                path.pop();
            }
        }
        path.truncate(saved);
        Ok(None)
    }

    fn find_predecessor(
        &self,
        hash: TreeHash,
        target: &[u8],
        path: &mut Vec<u8>,
    ) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let bucket = self.load_bucket(hash)?;
        if Self::is_empty_bucket(&bucket) {
            return Ok(None);
        }
        let saved = path.len();
        let cpl = common_prefix_len(&bucket.prefix, target);

        if cpl < bucket.prefix.len() {
            if cpl < target.len() && bucket.prefix[cpl] < target[cpl] {
                return self.rightmost(hash, path);
            }
            return Ok(None);
        }

        path.extend_from_slice(&bucket.prefix);
        let rest = &target[cpl..];
        if rest.is_empty() {
            path.truncate(saved);
            return Ok(None);
        }

        let target_nibble = rest[0] as usize;
        if let Some(child_hash) = bucket.children[target_nibble] {
            path.push(rest[0]);
            if let Some(found) = self.find_predecessor(child_hash, &rest[1..], path)? {
                path.truncate(saved);
                return Ok(Some(found));
            }
            path.pop();
        }
        for nibble in (0..target_nibble).rev() {
            if let Some(child_hash) = bucket.children[nibble] {
                path.push(nibble as u8);
                if let Some(found) = self.rightmost(child_hash, path)? {
                    path.truncate(saved);
                    return Ok(Some(found));
                }
                path.pop();
            }
        }
        if let Some(val) = &bucket.value {
            let key = nibbles_to_bytes(path)?;
            let bytes = self.resolve_value(val)?;
            path.truncate(saved);
            return Ok(Some((key, bytes)));
        }
        path.truncate(saved);
        Ok(None)
    }

    fn collect_range(
        &self,
        hash: TreeHash,
        path: &mut Vec<u8>,
        start: Bound<&Vec<u8>>,
        end: Bound<&Vec<u8>>,
        out: &mut Vec<(Vec<u8>, Bytes)>,
    ) -> Result<(), ArcError> {
        let bucket = self.load_bucket(hash)?;
        if Self::is_empty_bucket(&bucket) {
            return Ok(());
        }
        let saved = path.len();
        path.extend_from_slice(&bucket.prefix);
        if !subtree_intersects_range(path, start, end) {
            path.truncate(saved);
            return Ok(());
        }
        if let Some(val) = &bucket.value
            && key_in_range(path, start, end)
        {
            out.push((nibbles_to_bytes(path)?, self.resolve_value(val)?));
        }
        for (nibble, child_opt) in bucket.children.iter().enumerate() {
            if let Some(child_hash) = *child_opt {
                path.push(nibble as u8);
                self.collect_range(child_hash, path, start, end, out)?;
                path.pop();
            }
        }
        path.truncate(saved);
        Ok(())
    }
}

impl<R: BlockReader + ?Sized> OrderedMapView for ColdOrderedView<'_, R> {
    type Error = ArcError;

    fn get(&self, key: &[u8]) -> Result<Option<Bytes>, ArcError> {
        let nibbles = bytes_to_nibbles(key);
        self.get_rec(self.root, &nibbles)
    }

    fn lower_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let target = bytes_to_nibbles(key);
        let mut path = Vec::new();
        self.find_lower_bound(self.root, &target, &mut path, true)
    }

    fn upper_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let target = bytes_to_nibbles(key);
        let mut path = Vec::new();
        self.find_lower_bound(self.root, &target, &mut path, false)
    }

    fn predecessor(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        let target = bytes_to_nibbles(key);
        let mut path = Vec::new();
        self.find_predecessor(self.root, &target, &mut path)
    }

    fn range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, ArcError> {
        let start_n = bound_to_nibbles(start);
        let end_n = bound_to_nibbles(end);
        let mut out = Vec::new();
        let mut path = Vec::new();
        self.collect_range(
            self.root,
            &mut path,
            start_n.as_ref(),
            end_n.as_ref(),
            &mut out,
        )?;
        Ok(out)
    }

    fn prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Bytes)>, ArcError> {
        if prefix.is_empty() {
            return self.range(Bound::Unbounded, Bound::Unbounded);
        }
        match next_prefix_bound(prefix) {
            Some(upper) => self.range(Bound::Included(prefix), Bound::Excluded(&upper)),
            None => self.range(Bound::Included(prefix), Bound::Unbounded),
        }
    }
}

// ---------------------------------------------------------------------------
// Auto-Dispatching `SnapshotOrderedView` (Native `OrderedReader` -> Cold `PA3B`)
// ---------------------------------------------------------------------------

enum SnapshotOrderedBackend<'a, S: SnapshotView + ?Sized> {
    Native {
        reader: &'a dyn OrderedReader,
        index: &'a str,
    },
    Cold(ColdOrderedView<'a, S>),
}

/// Auto-dispatching [`OrderedMapView`] over any [`SnapshotView`].
///
/// If the snapshot's provider offers [`OrderedReader`] AND its tracked `ordered_index_root(index)`
/// cryptographically equals `expected_root`, queries dispatch natively to the provider's B-tree
/// index. Otherwise (e.g., `ProtectedSlabProvider`, `MemProvider`, post-transfer blocks without a
/// materialized secondary index, or historical roots), queries fall back transparently to
/// [`ColdOrderedView`] over canonical `PA3B` blocks.
pub struct SnapshotOrderedView<'a, S: SnapshotView + ?Sized> {
    backend: SnapshotOrderedBackend<'a, S>,
}

impl<'a, S: SnapshotView + ?Sized> SnapshotOrderedView<'a, S> {
    pub fn open(
        snap: &'a S,
        index: &'a str,
        expected_root: TreeHash,
        alg: &'a dyn HasherAlg,
        opts: DecodeOptions,
    ) -> Result<Self, ArcError> {
        Self::open_inner(snap, index, expected_root, alg, opts, None)
    }

    /// Open a [`SnapshotOrderedView`] passing a shared [`OrderedBucketCache`] used whenever the
    /// view falls back to cold `PA3B` traversal (zero cache overhead on native `OrderedReader` hits).
    pub fn open_with_cache(
        snap: &'a S,
        index: &'a str,
        expected_root: TreeHash,
        alg: &'a dyn HasherAlg,
        opts: DecodeOptions,
        cache: Arc<OrderedBucketCache>,
    ) -> Result<Self, ArcError> {
        Self::open_inner(snap, index, expected_root, alg, opts, Some(cache))
    }

    fn open_inner(
        snap: &'a S,
        index: &'a str,
        expected_root: TreeHash,
        alg: &'a dyn HasherAlg,
        opts: DecodeOptions,
        cache: Option<Arc<OrderedBucketCache>>,
    ) -> Result<Self, ArcError> {
        if let Some(reader) = snap.as_ordered_reader()
            && reader
                .ordered_index_root(index)
                .map_err(|e| ArcError::Store(e.to_string()))?
                == Some(expected_root)
        {
            return Ok(Self {
                backend: SnapshotOrderedBackend::Native { reader, index },
            });
        }
        let cold = match cache {
            Some(c) => ColdOrderedView::with_cache(expected_root, alg, snap, opts, c),
            None => ColdOrderedView::new(expected_root, alg, snap, opts),
        };
        Ok(Self {
            backend: SnapshotOrderedBackend::Cold(cold),
        })
    }

    /// Returns `true` iff this view is accelerated by the backing store's native [`OrderedReader`].
    pub fn is_native(&self) -> bool {
        matches!(self.backend, SnapshotOrderedBackend::Native { .. })
    }
}

impl<S: SnapshotView + ?Sized> OrderedMapView for SnapshotOrderedView<'_, S> {
    type Error = ArcError;

    fn get(&self, key: &[u8]) -> Result<Option<Bytes>, ArcError> {
        match &self.backend {
            SnapshotOrderedBackend::Native { reader, index } => reader
                .ordered_get(index, key)
                .map_err(|e| ArcError::Store(e.to_string())),
            SnapshotOrderedBackend::Cold(cold) => cold.get(key),
        }
    }

    fn lower_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        match &self.backend {
            SnapshotOrderedBackend::Native { reader, index } => reader
                .ordered_lower_bound(index, key)
                .map_err(|e| ArcError::Store(e.to_string())),
            SnapshotOrderedBackend::Cold(cold) => cold.lower_bound(key),
        }
    }

    fn upper_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        match &self.backend {
            SnapshotOrderedBackend::Native { reader, index } => reader
                .ordered_upper_bound(index, key)
                .map_err(|e| ArcError::Store(e.to_string())),
            SnapshotOrderedBackend::Cold(cold) => cold.upper_bound(key),
        }
    }

    fn predecessor(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, ArcError> {
        match &self.backend {
            SnapshotOrderedBackend::Native { reader, index } => reader
                .ordered_predecessor(index, key)
                .map_err(|e| ArcError::Store(e.to_string())),
            SnapshotOrderedBackend::Cold(cold) => cold.predecessor(key),
        }
    }

    fn range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, ArcError> {
        match &self.backend {
            SnapshotOrderedBackend::Native { reader, index } => reader
                .ordered_range(index, start, end)
                .map_err(|e| ArcError::Store(e.to_string())),
            SnapshotOrderedBackend::Cold(cold) => cold.range(start, end),
        }
    }

    fn prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Bytes)>, ArcError> {
        match &self.backend {
            SnapshotOrderedBackend::Native { reader, index } => reader
                .ordered_prefix(index, prefix)
                .map_err(|e| ArcError::Store(e.to_string())),
            SnapshotOrderedBackend::Cold(cold) => cold.prefix(prefix),
        }
    }
}

// ---------------------------------------------------------------------------
// Transitive In-Memory Delta Overlay (`OrderedDelta` + `LayeredOrderedView`)
// ---------------------------------------------------------------------------

/// Speculative or uncommitted in-memory ordered map mutation batch (upserts + tombstones).
///
/// Stackable over any [`OrderedMapView`] via [`LayeredOrderedView`] (including backing-store
/// [`SnapshotOrderedView`]s or parent fork [`LayeredOrderedView`]s), and flushable atomically to
/// both canonical `OrderedProtoMap` blocks and any provider's native [`OrderedWriter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrderedDelta {
    ops: BTreeMap<Vec<u8>, Option<Bytes>>,
}

impl OrderedDelta {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Bytes>) {
        self.ops.insert(key.into(), Some(value.into()));
    }

    pub fn remove(&mut self, key: impl Into<Vec<u8>>) {
        self.ops.insert(key.into(), None);
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn ops(&self) -> &BTreeMap<Vec<u8>, Option<Bytes>> {
        &self.ops
    }

    /// Apply this delta onto an in-memory [`OrderedProtoMap`].
    pub fn apply_to_map(&self, base: &OrderedProtoMap) -> OrderedProtoMap {
        let mut next = base.clone();
        for (k, v_opt) in &self.ops {
            match v_opt {
                Some(v) => next = next.insert(k, v.clone()),
                None => next = next.remove(k),
            }
        }
        next
    }

    /// Mirror this delta + canonical `new_root` watermark into a provider's native
    /// [`OrderedWriter`].
    pub fn apply_to_writer(
        &self,
        index: &str,
        new_root: TreeHash,
        writer: &mut dyn OrderedWriter,
    ) -> Result<(), StoreError> {
        for (k, v_opt) in &self.ops {
            match v_opt {
                Some(v) => writer.put_ordered_entry(index, k, v.as_ref())?,
                None => writer.delete_ordered_entry(index, k)?,
            }
        }
        writer.set_ordered_index_root(index, new_root)
    }

    /// Atomically update `base_map`, dehydrate its canonical `PA3B` blocks into `tx`, AND mirror
    /// the delta + new root watermark into `tx.as_ordered_writer()` if supported by the provider.
    pub fn commit_into_tx<R, Tx>(
        &self,
        base_map: &OrderedProtoMap,
        index: &str,
        alg: &dyn HasherAlg,
        reader: &R,
        tx: &mut Tx,
    ) -> Result<(OrderedProtoMap, TreeHash), ArcError>
    where
        R: BlockReader + ?Sized,
        Tx: WriteTransaction + ?Sized,
    {
        let next_map = self.apply_to_map(base_map);
        let new_root = next_map.dehydrate_into_tx(alg, reader, tx)?;
        if let Some(writer) = tx.as_ordered_writer() {
            self.apply_to_writer(index, new_root, writer)
                .map_err(|e| ArcError::Store(e.to_string()))?;
        }
        Ok((next_map, new_root))
    }
}

/// Transitive [`OrderedMapView`] layering an in-memory [`OrderedDelta`] over any `Base`
/// (`SnapshotOrderedView`, `OrderedProtoMap`, `ColdOrderedView`, or another `LayeredOrderedView`).
pub struct LayeredOrderedView<'a, Base: OrderedMapView + ?Sized> {
    base: &'a Base,
    delta: &'a OrderedDelta,
}

impl<'a, Base: OrderedMapView + ?Sized> LayeredOrderedView<'a, Base> {
    pub const fn new(base: &'a Base, delta: &'a OrderedDelta) -> Self {
        Self { base, delta }
    }
}

impl<Base: OrderedMapView + ?Sized> OrderedMapView for LayeredOrderedView<'_, Base> {
    type Error = Base::Error;

    fn get(&self, key: &[u8]) -> Result<Option<Bytes>, Base::Error> {
        if let Some(v_opt) = self.delta.ops.get(key) {
            return Ok(v_opt.clone());
        }
        self.base.get(key)
    }

    fn lower_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, Base::Error> {
        let delta_cand = self
            .delta
            .ops
            .range::<[u8], _>((Bound::Included(key), Bound::Unbounded))
            .find_map(|(k, v_opt)| v_opt.as_ref().map(|v| (k.clone(), v.clone())));

        let mut cursor: Option<Vec<u8>> = None;
        let mut base_cand = None;
        loop {
            let next = match &cursor {
                None => self.base.lower_bound(key)?,
                Some(c) => self.base.upper_bound(c)?,
            };
            let Some((bk, bv)) = next else {
                break;
            };
            if delta_cand.as_ref().is_some_and(|(dk, _)| *dk <= bk) {
                break;
            }
            if self.delta.ops.contains_key(&bk) {
                cursor = Some(bk);
                continue;
            }
            base_cand = Some((bk, bv));
            break;
        }

        Ok(match (delta_cand, base_cand) {
            (Some(d), Some(b)) => Some(if d.0 <= b.0 { d } else { b }),
            (Some(d), None) => Some(d),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        })
    }

    fn upper_bound(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, Base::Error> {
        let delta_cand = self
            .delta
            .ops
            .range::<[u8], _>((Bound::Excluded(key), Bound::Unbounded))
            .find_map(|(k, v_opt)| v_opt.as_ref().map(|v| (k.clone(), v.clone())));

        let mut cursor: Option<Vec<u8>> = None;
        let mut base_cand = None;
        loop {
            let next = match &cursor {
                None => self.base.upper_bound(key)?,
                Some(c) => self.base.upper_bound(c)?,
            };
            let Some((bk, bv)) = next else {
                break;
            };
            if delta_cand.as_ref().is_some_and(|(dk, _)| *dk <= bk) {
                break;
            }
            if self.delta.ops.contains_key(&bk) {
                cursor = Some(bk);
                continue;
            }
            base_cand = Some((bk, bv));
            break;
        }

        Ok(match (delta_cand, base_cand) {
            (Some(d), Some(b)) => Some(if d.0 <= b.0 { d } else { b }),
            (Some(d), None) => Some(d),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        })
    }

    fn predecessor(&self, key: &[u8]) -> Result<Option<(Vec<u8>, Bytes)>, Base::Error> {
        let delta_cand = self
            .delta
            .ops
            .range::<[u8], _>((Bound::Unbounded, Bound::Excluded(key)))
            .rev()
            .find_map(|(k, v_opt)| v_opt.as_ref().map(|v| (k.clone(), v.clone())));

        let mut cursor: Option<Vec<u8>> = None;
        let mut base_cand = None;
        loop {
            let prev = match &cursor {
                None => self.base.predecessor(key)?,
                Some(c) => self.base.predecessor(c)?,
            };
            let Some((bk, bv)) = prev else {
                break;
            };
            if delta_cand.as_ref().is_some_and(|(dk, _)| *dk >= bk) {
                break;
            }
            if self.delta.ops.contains_key(&bk) {
                cursor = Some(bk);
                continue;
            }
            base_cand = Some((bk, bv));
            break;
        }

        Ok(match (delta_cand, base_cand) {
            (Some(d), Some(b)) => Some(if d.0 >= b.0 { d } else { b }),
            (Some(d), None) => Some(d),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        })
    }

    fn range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, Base::Error> {
        let base_rows = self.base.range(start, end)?;
        let mut base_iter = base_rows.into_iter().peekable();
        let mut delta_iter = self.delta.ops.range::<[u8], _>((start, end)).peekable();
        let mut out = Vec::new();

        loop {
            match (base_iter.peek(), delta_iter.peek()) {
                (Some((bk, _)), Some((dk, _))) => match bk.as_slice().cmp(dk.as_slice()) {
                    std::cmp::Ordering::Less => {
                        out.push(base_iter.next().unwrap());
                    }
                    std::cmp::Ordering::Equal => {
                        let _ = base_iter.next();
                        let (dk, dv_opt) = delta_iter.next().unwrap();
                        if let Some(dv) = dv_opt {
                            out.push((dk.clone(), dv.clone()));
                        }
                    }
                    std::cmp::Ordering::Greater => {
                        let (dk, dv_opt) = delta_iter.next().unwrap();
                        if let Some(dv) = dv_opt {
                            out.push((dk.clone(), dv.clone()));
                        }
                    }
                },
                (Some(_), None) => {
                    out.extend(base_iter);
                    break;
                }
                (None, Some(_)) => {
                    for (dk, dv_opt) in delta_iter {
                        if let Some(dv) = dv_opt {
                            out.push((dk.clone(), dv.clone()));
                        }
                    }
                    break;
                }
                (None, None) => break,
            }
        }
        Ok(out)
    }

    fn prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Bytes)>, Base::Error> {
        if prefix.is_empty() {
            return self.range(Bound::Unbounded, Bound::Unbounded);
        }
        match next_prefix_bound(prefix) {
            Some(upper) => self.range(Bound::Included(prefix), Bound::Excluded(&upper)),
            None => self.range(Bound::Included(prefix), Bound::Unbounded),
        }
    }
}

// ---------------------------------------------------------------------------
// Cold-Spine Mutation Engine (`OrderedDelta::apply_cold_into_tx` / `commit_cold_into_tx`)
// ---------------------------------------------------------------------------

/// I/O diagnostics returned by cold-spine ordered map mutations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ColdOrderedMutationStats {
    /// Existing `PA3B` blocks loaded from the backing [`BlockReader`].
    pub blocks_read: usize,
    /// New `PA3B` (and chunked value) blocks written into the [`WriteTransaction`].
    pub blocks_written: usize,
    /// Untouched child subtrees kept completely cold (referenced strictly by 32-byte `TreeHash`).
    pub cold_subtrees_reused: usize,
}

struct LoadedColdEdit {
    prefix: Vec<u8>,
    value: Option<ColdBucketValue>,
    children: [Option<Box<ColdEditNode>>; 16],
    dirty: bool,
    original_hash: Option<TreeHash>,
}

enum ColdEditNode {
    Cold(TreeHash),
    Loaded(LoadedColdEdit),
}

impl LoadedColdEdit {
    fn leaf(prefix: Vec<u8>, value: Bytes) -> Self {
        Self {
            prefix,
            value: Some(ColdBucketValue::Inline(value)),
            children: std::array::from_fn(|_| None),
            dirty: true,
            original_hash: None,
        }
    }

    fn is_empty_bucket(&self) -> bool {
        self.value.is_none() && self.children.iter().all(Option::is_none)
    }

    fn child_count(&self) -> usize {
        self.children.iter().filter(|c| c.is_some()).count()
    }
}

fn load_cold_edit<R: BlockReader + ?Sized>(
    node: ColdEditNode,
    reader: &R,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
    stats: &mut ColdOrderedMutationStats,
) -> Result<LoadedColdEdit, ArcError> {
    match node {
        ColdEditNode::Loaded(l) => Ok(l),
        ColdEditNode::Cold(hash) => {
            let raw = reader
                .get(&hash)
                .map_err(|e| ArcError::Store(e.to_string()))?
                .ok_or(ArcError::MissingBlock(hash))?;
            stats.blocks_read += 1;
            let bucket = decode_cold_pa3b_bucket(hash, &raw, alg, reader, opts)?;
            let mut children: [Option<Box<ColdEditNode>>; 16] = std::array::from_fn(|_| None);
            for (nibble, ch_opt) in bucket.children.into_iter().enumerate() {
                if let Some(ch) = ch_opt {
                    children[nibble] = Some(Box::new(ColdEditNode::Cold(ch)));
                }
            }
            Ok(LoadedColdEdit {
                prefix: bucket.prefix,
                value: bucket.value,
                children,
                dirty: false,
                original_hash: Some(hash),
            })
        }
    }
}

fn insert_cold_edit<R: BlockReader + ?Sized>(
    node_opt: Option<ColdEditNode>,
    key: &[u8],
    value: Bytes,
    reader: &R,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
    stats: &mut ColdOrderedMutationStats,
) -> Result<(ColdEditNode, bool), ArcError> {
    let Some(node) = node_opt else {
        return Ok((
            ColdEditNode::Loaded(LoadedColdEdit::leaf(key.to_vec(), value)),
            true,
        ));
    };
    let mut loaded = load_cold_edit(node, reader, alg, opts, stats)?;
    if loaded.is_empty_bucket() {
        return Ok((
            ColdEditNode::Loaded(LoadedColdEdit::leaf(key.to_vec(), value)),
            true,
        ));
    }

    let cpl = common_prefix_len(&loaded.prefix, key);
    if cpl < loaded.prefix.len() {
        let old_nibble = loaded.prefix[cpl] as usize;
        let shared_prefix = loaded.prefix[..cpl].to_vec();
        loaded.prefix = loaded.prefix[cpl + 1..].to_vec();
        loaded.dirty = true;
        loaded.original_hash = None;

        let mut parent = LoadedColdEdit {
            prefix: shared_prefix,
            value: None,
            children: std::array::from_fn(|_| None),
            dirty: true,
            original_hash: None,
        };
        parent.children[old_nibble] = Some(Box::new(ColdEditNode::Loaded(loaded)));
        if cpl == key.len() {
            parent.value = Some(ColdBucketValue::Inline(value));
        } else {
            let new_nibble = key[cpl] as usize;
            parent.children[new_nibble] = Some(Box::new(ColdEditNode::Loaded(
                LoadedColdEdit::leaf(key[cpl + 1..].to_vec(), value),
            )));
        }
        return Ok((ColdEditNode::Loaded(parent), true));
    }

    let rest = &key[cpl..];
    if rest.is_empty() {
        let was_new = loaded.value.is_none();
        loaded.value = Some(ColdBucketValue::Inline(value));
        loaded.dirty = true;
        loaded.original_hash = None;
        return Ok((ColdEditNode::Loaded(loaded), was_new));
    }

    let nibble = rest[0] as usize;
    let existing = loaded.children[nibble].take().map(|b| *b);
    let (updated, was_new) =
        insert_cold_edit(existing, &rest[1..], value, reader, alg, opts, stats)?;
    loaded.children[nibble] = Some(Box::new(updated));
    loaded.dirty = true;
    loaded.original_hash = None;
    Ok((ColdEditNode::Loaded(loaded), was_new))
}

fn remove_cold_edit<R: BlockReader + ?Sized>(
    node_opt: Option<ColdEditNode>,
    key: &[u8],
    reader: &R,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
    stats: &mut ColdOrderedMutationStats,
) -> Result<(Option<ColdEditNode>, bool), ArcError> {
    let Some(node) = node_opt else {
        return Ok((None, false));
    };
    let mut loaded = load_cold_edit(node, reader, alg, opts, stats)?;
    if loaded.is_empty_bucket() {
        return Ok((None, false));
    }
    if !key.starts_with(&loaded.prefix) {
        return Ok((Some(ColdEditNode::Loaded(loaded)), false));
    }

    let rest = &key[loaded.prefix.len()..];
    if rest.is_empty() {
        if loaded.value.is_none() {
            return Ok((Some(ColdEditNode::Loaded(loaded)), false));
        }
        loaded.value = None;
        loaded.dirty = true;
        loaded.original_hash = None;
    } else {
        let nibble = rest[0] as usize;
        let Some(existing) = loaded.children[nibble].take() else {
            return Ok((Some(ColdEditNode::Loaded(loaded)), false));
        };
        let (updated_child, removed) =
            remove_cold_edit(Some(*existing), &rest[1..], reader, alg, opts, stats)?;
        loaded.children[nibble] = updated_child.map(Box::new);
        if !removed {
            return Ok((Some(ColdEditNode::Loaded(loaded)), false));
        }
        loaded.dirty = true;
        loaded.original_hash = None;
    }

    // Patricia canonical upward-suction collapse when a node holds no value and <= 1 child.
    if loaded.value.is_none() {
        let count = loaded.child_count();
        if count == 0 {
            return Ok((None, true));
        }
        if count == 1 {
            let (sole_nibble, sole_box) = loaded
                .children
                .iter_mut()
                .enumerate()
                .find_map(|(n, slot)| slot.take().map(|b| (n as u8, b)))
                .expect("child_count == 1");
            let mut sole = load_cold_edit(*sole_box, reader, alg, opts, stats)?;
            let mut merged_prefix = Vec::with_capacity(loaded.prefix.len() + 1 + sole.prefix.len());
            merged_prefix.extend_from_slice(&loaded.prefix);
            merged_prefix.push(sole_nibble);
            merged_prefix.extend_from_slice(&sole.prefix);
            sole.prefix = merged_prefix;
            sole.dirty = true;
            sole.original_hash = None;
            return Ok((Some(ColdEditNode::Loaded(sole)), true));
        }
    }

    Ok((Some(ColdEditNode::Loaded(loaded)), true))
}

/// One encoded `PA3B` (or chunked value) block inside a [`ColdOrderedPatch`], optionally carrying
/// explicit GC child edges (such as entity `TreeHash` roots embedded in ordered leaf values) so
/// `StorageProvider::reclaim_unreachable` keeps indexed entities alive in O(1) manifest roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdOrderedPatchBlock {
    pub hash: TreeHash,
    pub bytes: Bytes,
    pub children: Vec<TreeHash>,
}

/// Self-contained result of planning a cold-spine [`OrderedDelta`] mutation against a prior root.
///
/// Compute **once** on a leader (or Raft proposer) via [`OrderedDelta::plan_cold_patch`] or
/// [`OrderedDelta::plan_cold_patch_with_leaf_children`], then stage the already-encoded blocks into
/// any number of replicas' [`WriteTransaction`]s via [`Self::stage_into_tx`] or
/// [`Self::stage_with_delta_into_tx`] without re-decoding or re-hashing the PA3B spine per replica.
#[derive(Clone, Debug)]
pub struct ColdOrderedPatch {
    pub new_root: TreeHash,
    pub blocks: Vec<ColdOrderedPatchBlock>,
    pub stats: ColdOrderedMutationStats,
    /// Number of brand-new keys inserted by this delta (not previously present in the map).
    pub entries_added: usize,
    /// Number of existing keys removed by this delta.
    pub entries_removed: usize,
}

impl ColdOrderedPatch {
    /// Stage all newly encoded blocks (with any GC leaf child edges) into `tx`.
    pub fn stage_into_tx<Tx: WriteTransaction + ?Sized>(
        &self,
        tx: &mut Tx,
    ) -> Result<(), ArcError> {
        for b in &self.blocks {
            let blk = if b.children.is_empty() {
                BorrowedBlock::new(b.hash, b.bytes.as_ref())
            } else {
                BorrowedBlock::new(b.hash, b.bytes.as_ref()).with_children(&b.children)
            };
            tx.put_block(blk)
                .map_err(|e| ArcError::Store(e.to_string()))?;
        }
        Ok(())
    }

    /// Stage all newly encoded blocks into `tx` AND mirror `delta` + `self.new_root` watermark into
    /// `tx.as_ordered_writer()` (Redb, SQLite, Fjall) atomically in the same transaction.
    pub fn stage_with_delta_into_tx<Tx: WriteTransaction + ?Sized>(
        &self,
        index: &str,
        delta: &OrderedDelta,
        tx: &mut Tx,
    ) -> Result<(), ArcError> {
        self.stage_into_tx(tx)?;
        if let Some(writer) = tx.as_ordered_writer() {
            delta
                .apply_to_writer(index, self.new_root, writer)
                .map_err(|e| ArcError::Store(e.to_string()))?;
        }
        Ok(())
    }
}

struct CollectPatchTx<'a> {
    written: &'a mut HashSet<TreeHash>,
    blocks: &'a mut Vec<ColdOrderedPatchBlock>,
    blocks_written: &'a mut usize,
}

impl WriteTransaction for CollectPatchTx<'_> {
    fn put_block(&mut self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        if self.written.insert(block.hash) {
            self.blocks.push(ColdOrderedPatchBlock {
                hash: block.hash,
                bytes: Bytes::copy_from_slice(block.bytes),
                children: block.children.to_vec(),
            });
            *self.blocks_written += 1;
        }
        Ok(())
    }

    fn publish_manifest(
        &mut self,
        _name: &str,
        _manifest: &crate::provider::PublishedManifest,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    fn cas_manifest(
        &mut self,
        _name: &str,
        _expected_gen: Option<u64>,
        _manifest: &crate::provider::PublishedManifest,
    ) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn delete_manifest(&mut self, _name: &str) -> Result<(), StoreError> {
        Ok(())
    }

    fn commit(
        self,
        _sync: crate::provider::SyncMode,
    ) -> Result<crate::provider::CommitReceipt, StoreError> {
        Err(Box::new(std::io::Error::other(
            "CollectPatchTx does not own commit",
        )))
    }
}

#[allow(clippy::too_many_arguments)]
fn flush_cold_edit_to_patch<R, F>(
    node: ColdEditNode,
    alg: &dyn HasherAlg,
    reader: &R,
    written: &mut HashSet<TreeHash>,
    blocks: &mut Vec<ColdOrderedPatchBlock>,
    stats: &mut ColdOrderedMutationStats,
    extract_leaf_children: &mut F,
) -> Result<TreeHash, ArcError>
where
    R: BlockReader + ?Sized,
    F: FnMut(&[u8], &mut Vec<TreeHash>),
{
    match node {
        ColdEditNode::Cold(h) => {
            stats.cold_subtrees_reused += 1;
            Ok(h)
        }
        ColdEditNode::Loaded(loaded) => {
            if !loaded.dirty
                && let Some(h) = loaded.original_hash
            {
                stats.cold_subtrees_reused += 1;
                return Ok(h);
            }
            let mut child_hashes: [Option<TreeHash>; 16] = [None; 16];
            for (nibble, child_opt) in loaded.children.into_iter().enumerate() {
                if let Some(child_box) = child_opt {
                    child_hashes[nibble] = Some(flush_cold_edit_to_patch(
                        *child_box,
                        alg,
                        reader,
                        written,
                        blocks,
                        stats,
                        extract_leaf_children,
                    )?);
                }
            }

            let mut leaf_children = Vec::new();
            if let Some(ColdBucketValue::Inline(b)) = &loaded.value {
                extract_leaf_children(b.as_ref(), &mut leaf_children);
            }

            let cfg = provisional_chunk_config();
            let packed_len = if loaded.prefix.is_empty() {
                0
            } else {
                2 + loaded.prefix.len().div_ceil(2)
            };
            let needs_chunking = packed_len > cfg.inline_bytes_threshold
                || matches!(&loaded.value, Some(ColdBucketValue::Inline(b)) if b.len() > cfg.inline_bytes_threshold);

            if !needs_chunking {
                let (h, bytes) = encode_cold_pa3b_node(
                    &loaded.prefix,
                    loaded.value.as_ref(),
                    &child_hashes,
                    alg,
                )?;
                if !written.contains(&h)
                    && !reader
                        .contains(&h)
                        .map_err(|e| ArcError::Store(e.to_string()))?
                {
                    written.insert(h);
                    blocks.push(ColdOrderedPatchBlock {
                        hash: h,
                        bytes,
                        children: leaf_children,
                    });
                    stats.blocks_written += 1;
                }
                return Ok(h);
            }

            // Large value or large prefix: dehydrate chunked bytes + bucket block into patch.
            let mut fields = BTreeMap::new();
            if packed_len > 0 {
                fields.insert(
                    FIELD_PATH_NIBBLES,
                    FieldValue::Bytes(Bytes::from(pack_nibbles(&loaded.prefix))),
                );
            }
            if let Some(val) = loaded.value {
                let fv = match val {
                    ColdBucketValue::Inline(b) => FieldValue::Bytes(b),
                    ColdBucketValue::Cold(h) => FieldValue::ColdBytes(ColdRef::single(h)),
                };
                fields.insert(FIELD_VALUE, fv);
            }
            for (nibble, ch_opt) in child_hashes.iter().enumerate() {
                if let Some(ch) = ch_opt {
                    fields.insert(
                        FIELD_CHILD_BASE + nibble as u32,
                        FieldValue::Message(NodeRef::cold(*ch)),
                    );
                }
            }
            let shallow = ProtoArc::from_node(Arc::new(ProtoNode::new_with_kind(
                NodeKind::Bucket,
                RedactionMode::None,
                fields,
                Vec::new(),
            )));
            let start_idx = blocks.len();
            let mut collect_tx = CollectPatchTx {
                written,
                blocks,
                blocks_written: &mut stats.blocks_written,
            };
            let root = dehydrate_into_tx(&shallow, alg, reader, &mut collect_tx)?;
            if !leaf_children.is_empty()
                && let Some(root_blk) = blocks[start_idx..].iter_mut().find(|b| b.hash == root)
            {
                root_blk.children.extend(leaf_children);
            }
            Ok(root)
        }
    }
}

impl OrderedDelta {
    /// Plan a reusable [`ColdOrderedPatch`] directly against a cold persisted `PA3B` root
    /// (`prev_root`, or `None` for a fresh map) without holding the full [`OrderedProtoMap`] hot
    /// in RAM.
    ///
    /// Reads only the `O(|delta| * log_16 N)` `PA3B` blocks along mutated key paths and returns
    /// the minimal set of newly encoded blocks ready to replicate across any number of replicas.
    pub fn plan_cold_patch<R>(
        &self,
        prev_root: Option<TreeHash>,
        alg: &dyn HasherAlg,
        reader: &R,
        opts: &DecodeOptions,
    ) -> Result<ColdOrderedPatch, ArcError>
    where
        R: BlockReader + ?Sized,
    {
        self.plan_cold_patch_with_leaf_children(prev_root, alg, reader, opts, |_, _| {})
    }

    /// Plan a reusable [`ColdOrderedPatch`] while attaching GC-traceable child [`TreeHash`] edges
    /// extracted from each written leaf's inline value (e.g., 33-byte entity pointers).
    ///
    /// Because `extract_leaf_children` runs whenever a leaf bucket is created, split, or collapsed
    /// by Patricia upward suction, `StorageProvider::reclaim_unreachable` traces directly through
    /// the `PA3B` index root to all referenced entities using O(1) `PublishedManifest::pinned_roots`.
    pub fn plan_cold_patch_with_leaf_children<R, F>(
        &self,
        prev_root: Option<TreeHash>,
        alg: &dyn HasherAlg,
        reader: &R,
        opts: &DecodeOptions,
        mut extract_leaf_children: F,
    ) -> Result<ColdOrderedPatch, ArcError>
    where
        R: BlockReader + ?Sized,
        F: FnMut(&[u8], &mut Vec<TreeHash>),
    {
        let mut stats = ColdOrderedMutationStats::default();
        let mut blocks = Vec::new();
        let mut entries_added = 0usize;
        let mut entries_removed = 0usize;
        if self.ops.is_empty() {
            if let Some(r) = prev_root {
                return Ok(ColdOrderedPatch {
                    new_root: r,
                    blocks,
                    stats,
                    entries_added,
                    entries_removed,
                });
            }
            let (empty_hash, empty_bytes) = encode_empty_pa3b(alg)?;
            if !reader
                .contains(&empty_hash)
                .map_err(|e| ArcError::Store(e.to_string()))?
            {
                blocks.push(ColdOrderedPatchBlock {
                    hash: empty_hash,
                    bytes: empty_bytes,
                    children: Vec::new(),
                });
                stats.blocks_written += 1;
            }
            return Ok(ColdOrderedPatch {
                new_root: empty_hash,
                blocks,
                stats,
                entries_added,
                entries_removed,
            });
        }

        let mut root = prev_root.map(ColdEditNode::Cold);
        for (key, val_opt) in &self.ops {
            let nibbles = bytes_to_nibbles(key);
            match val_opt {
                Some(val) => {
                    let (next_root, was_new) = insert_cold_edit(
                        root,
                        &nibbles,
                        val.clone(),
                        reader,
                        alg,
                        opts,
                        &mut stats,
                    )?;
                    root = Some(next_root);
                    if was_new {
                        entries_added += 1;
                    }
                }
                None => {
                    let (next_root, removed) =
                        remove_cold_edit(root, &nibbles, reader, alg, opts, &mut stats)?;
                    root = next_root;
                    if removed {
                        entries_removed += 1;
                    }
                }
            }
        }

        let Some(final_root) = root else {
            let (empty_hash, empty_bytes) = encode_empty_pa3b(alg)?;
            if !reader
                .contains(&empty_hash)
                .map_err(|e| ArcError::Store(e.to_string()))?
            {
                blocks.push(ColdOrderedPatchBlock {
                    hash: empty_hash,
                    bytes: empty_bytes,
                    children: Vec::new(),
                });
                stats.blocks_written += 1;
            }
            return Ok(ColdOrderedPatch {
                new_root: empty_hash,
                blocks,
                stats,
                entries_added,
                entries_removed,
            });
        };

        let mut written = HashSet::new();
        let new_root = flush_cold_edit_to_patch(
            final_root,
            alg,
            reader,
            &mut written,
            &mut blocks,
            &mut stats,
            &mut extract_leaf_children,
        )?;
        Ok(ColdOrderedPatch {
            new_root,
            blocks,
            stats,
            entries_added,
            entries_removed,
        })
    }

    /// Apply this delta directly against a cold persisted `PA3B` root (`prev_root`, or `None` for
    /// a fresh map) without holding the full [`OrderedProtoMap`] hot in RAM.
    ///
    /// Reads only the `O(|delta| * log_16 N)` `PA3B` blocks along mutated key paths (plus at most
    /// one surviving child per Patricia upward-suction collapse on deletions), leaves every
    /// untouched subtree completely cold by its 32-byte `TreeHash`, and writes only the newly
    /// created `PA3B` blocks into `tx`.
    pub fn apply_cold_into_tx<R, Tx>(
        &self,
        prev_root: Option<TreeHash>,
        alg: &dyn HasherAlg,
        reader: &R,
        tx: &mut Tx,
        opts: &DecodeOptions,
    ) -> Result<(TreeHash, ColdOrderedMutationStats), ArcError>
    where
        R: BlockReader + ?Sized,
        Tx: WriteTransaction + ?Sized,
    {
        let patch = self.plan_cold_patch(prev_root, alg, reader, opts)?;
        patch.stage_into_tx(tx)?;
        Ok((patch.new_root, patch.stats))
    }

    /// Cold-spine replacement for [`Self::commit_into_tx`]: updates only the `O(|delta| * log_16 N)`
    /// modified `PA3B` spine from `prev_root` into `tx` (never requiring a hot [`OrderedProtoMap`]
    /// in RAM) AND mirrors the exact delta + `new_root` watermark into `tx.as_ordered_writer()`
    /// (Redb, SQLite, Fjall) atomically in the same transaction.
    pub fn commit_cold_into_tx<R, Tx>(
        &self,
        prev_root: Option<TreeHash>,
        index: &str,
        alg: &dyn HasherAlg,
        reader: &R,
        tx: &mut Tx,
        opts: &DecodeOptions,
    ) -> Result<(TreeHash, ColdOrderedMutationStats), ArcError>
    where
        R: BlockReader + ?Sized,
        Tx: WriteTransaction + ?Sized,
    {
        let patch = self.plan_cold_patch(prev_root, alg, reader, opts)?;
        patch.stage_with_delta_into_tx(index, self, tx)?;
        Ok((patch.new_root, patch.stats))
    }
}

impl OrderedProtoMap {
    /// Convenience forwarding wrapper for [`OrderedDelta::apply_cold_into_tx`].
    pub fn apply_delta_cold_into_tx<R, Tx>(
        prev_root: Option<TreeHash>,
        delta: &OrderedDelta,
        alg: &dyn HasherAlg,
        reader: &R,
        tx: &mut Tx,
        opts: &DecodeOptions,
    ) -> Result<(TreeHash, ColdOrderedMutationStats), ArcError>
    where
        R: BlockReader + ?Sized,
        Tx: WriteTransaction + ?Sized,
    {
        delta.apply_cold_into_tx(prev_root, alg, reader, tx, opts)
    }
}

// ---------------------------------------------------------------------------
// Split-Invariant Cold Patricia Folding (`fold_cold_roots`) & Cold Range Proofs
// ---------------------------------------------------------------------------

/// Diagnostics emitted when folding multiple disjoint split roots into one canonical domain root.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ColdFoldStats {
    pub splits_folded: usize,
    pub blocks_read: usize,
    pub cold_subtrees_reused: usize,
    pub overlay_blocks_created: usize,
}

/// Canonical root and top-spine overlay blocks produced by [`fold_cold_roots`].
#[derive(Clone, Debug)]
pub struct FoldedOrderedRoot {
    pub root_hash: TreeHash,
    pub overlay: BTreeMap<TreeHash, Bytes>,
    pub stats: ColdFoldStats,
}

/// Composite [`BlockReader`] combining synthesized fold overlay blocks with the underlying split
/// snapshot readers so [`ColdOrderedView`], [`prove_cold_range`], and `prove_cold_morton_box`
/// traverse folded multi-split roots seamlessly without copying cold subtrees.
pub struct FoldedBlockReader<'a> {
    overlay: &'a BTreeMap<TreeHash, Bytes>,
    splits: Vec<&'a dyn BlockReader>,
}

impl<'a> FoldedBlockReader<'a> {
    pub fn new(overlay: &'a BTreeMap<TreeHash, Bytes>, splits: Vec<&'a dyn BlockReader>) -> Self {
        Self { overlay, splits }
    }
}

impl BlockReader for FoldedBlockReader<'_> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        if let Some(b) = self.overlay.get(hash) {
            return Ok(Some(b.clone()));
        }
        for s in &self.splits {
            if let Some(b) = s.get(hash)? {
                return Ok(Some(b));
            }
        }
        Ok(None)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if self.overlay.contains_key(hash) {
            return Ok(true);
        }
        for s in &self.splits {
            if s.contains(hash)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

struct LoadedFoldNode<'a> {
    prefix: Vec<u8>,
    value: Option<ColdBucketValue>,
    children: [Option<Box<ColdFoldNode<'a>>>; 16],
    cached_hash: Option<TreeHash>,
}

enum ColdFoldNode<'a> {
    Cold {
        hash: TreeHash,
        reader: &'a dyn BlockReader,
    },
    Loaded(LoadedFoldNode<'a>),
}

impl LoadedFoldNode<'_> {
    fn is_empty_bucket(&self) -> bool {
        self.value.is_none() && self.children.iter().all(Option::is_none)
    }
}

fn load_cold_fold_node<'a>(
    node: ColdFoldNode<'a>,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
    stats: &mut ColdFoldStats,
) -> Result<LoadedFoldNode<'a>, ArcError> {
    match node {
        ColdFoldNode::Loaded(l) => Ok(l),
        ColdFoldNode::Cold { hash, reader } => {
            let raw = reader
                .get(&hash)
                .map_err(|e| ArcError::Store(e.to_string()))?
                .ok_or(ArcError::MissingBlock(hash))?;
            stats.blocks_read += 1;
            let bucket = decode_cold_pa3b_bucket(hash, &raw, alg, reader, opts)?;
            let mut children: [Option<Box<ColdFoldNode<'a>>>; 16] = std::array::from_fn(|_| None);
            for (nibble, ch_opt) in bucket.children.into_iter().enumerate() {
                if let Some(ch) = ch_opt {
                    children[nibble] = Some(Box::new(ColdFoldNode::Cold { hash: ch, reader }));
                }
            }
            Ok(LoadedFoldNode {
                prefix: bucket.prefix,
                value: bucket.value,
                children,
                cached_hash: Some(hash),
            })
        }
    }
}

fn merge_cold_fold_nodes<'a>(
    a: ColdFoldNode<'a>,
    b: ColdFoldNode<'a>,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
    stats: &mut ColdFoldStats,
) -> Result<ColdFoldNode<'a>, ArcError> {
    let mut la = load_cold_fold_node(a, alg, opts, stats)?;
    let mut lb = load_cold_fold_node(b, alg, opts, stats)?;

    if la.is_empty_bucket() {
        return Ok(ColdFoldNode::Loaded(lb));
    }
    if lb.is_empty_bucket() {
        return Ok(ColdFoldNode::Loaded(la));
    }

    let cpl = common_prefix_len(&la.prefix, &lb.prefix);

    if cpl == la.prefix.len() && cpl == lb.prefix.len() {
        if la.value.is_some() && lb.value.is_some() {
            return Err(ArcError::DecodeBlock(
                "duplicate key across folded splits".into(),
            ));
        }
        let value = la.value.or(lb.value);
        let mut children: [Option<Box<ColdFoldNode<'a>>>; 16] = std::array::from_fn(|_| None);
        for (nibble, slot) in children.iter_mut().enumerate() {
            let ca = la.children[nibble].take().map(|x| *x);
            let cb = lb.children[nibble].take().map(|x| *x);
            *slot = match (ca, cb) {
                (Some(x), Some(y)) => {
                    Some(Box::new(merge_cold_fold_nodes(x, y, alg, opts, stats)?))
                }
                (Some(x), None) | (None, Some(x)) => Some(Box::new(x)),
                (None, None) => None,
            };
        }
        return Ok(ColdFoldNode::Loaded(LoadedFoldNode {
            prefix: la.prefix,
            value,
            children,
            cached_hash: None,
        }));
    }

    if cpl == la.prefix.len() {
        let next_nibble = lb.prefix[cpl] as usize;
        lb.prefix = lb.prefix[cpl + 1..].to_vec();
        lb.cached_hash = None;
        let existing = la.children[next_nibble].take().map(|x| *x);
        la.children[next_nibble] = Some(Box::new(match existing {
            Some(ex) => merge_cold_fold_nodes(ex, ColdFoldNode::Loaded(lb), alg, opts, stats)?,
            None => ColdFoldNode::Loaded(lb),
        }));
        la.cached_hash = None;
        return Ok(ColdFoldNode::Loaded(la));
    }

    if cpl == lb.prefix.len() {
        let next_nibble = la.prefix[cpl] as usize;
        la.prefix = la.prefix[cpl + 1..].to_vec();
        la.cached_hash = None;
        let existing = lb.children[next_nibble].take().map(|x| *x);
        lb.children[next_nibble] = Some(Box::new(match existing {
            Some(ex) => merge_cold_fold_nodes(ColdFoldNode::Loaded(la), ex, alg, opts, stats)?,
            None => ColdFoldNode::Loaded(la),
        }));
        lb.cached_hash = None;
        return Ok(ColdFoldNode::Loaded(lb));
    }

    let shared = la.prefix[..cpl].to_vec();
    let na = la.prefix[cpl] as usize;
    let nb = lb.prefix[cpl] as usize;
    la.prefix = la.prefix[cpl + 1..].to_vec();
    la.cached_hash = None;
    lb.prefix = lb.prefix[cpl + 1..].to_vec();
    lb.cached_hash = None;

    let mut children: [Option<Box<ColdFoldNode<'a>>>; 16] = std::array::from_fn(|_| None);
    children[na] = Some(Box::new(ColdFoldNode::Loaded(la)));
    children[nb] = Some(Box::new(ColdFoldNode::Loaded(lb)));
    Ok(ColdFoldNode::Loaded(LoadedFoldNode {
        prefix: shared,
        value: None,
        children,
        cached_hash: None,
    }))
}

fn finalize_cold_fold_node(
    node: ColdFoldNode<'_>,
    alg: &dyn HasherAlg,
    overlay: &mut BTreeMap<TreeHash, Bytes>,
    stats: &mut ColdFoldStats,
) -> Result<TreeHash, ArcError> {
    match node {
        ColdFoldNode::Cold { hash, .. } => {
            stats.cold_subtrees_reused += 1;
            Ok(hash)
        }
        ColdFoldNode::Loaded(loaded) => {
            if let Some(h) = loaded.cached_hash {
                stats.cold_subtrees_reused += 1;
                return Ok(h);
            }
            let mut child_hashes: [Option<TreeHash>; 16] = [None; 16];
            for (nibble, child_opt) in loaded.children.into_iter().enumerate() {
                if let Some(child_box) = child_opt {
                    child_hashes[nibble] =
                        Some(finalize_cold_fold_node(*child_box, alg, overlay, stats)?);
                }
            }
            let (hash, bytes) =
                encode_cold_pa3b_node(&loaded.prefix, loaded.value.as_ref(), &child_hashes, alg)?;
            if overlay.insert(hash, bytes).is_none() {
                stats.overlay_blocks_created += 1;
            }
            Ok(hash)
        }
    }
}

/// Fold `S` disjoint persisted `OrderedProtoMap` (`PA3B`) split roots into a single canonical
/// root `TreeHash` bit-for-bit identical to inserting all live entries into one unsplit map.
///
/// Reads only the split root blocks (and any shared prefix boundary spine), leaving every
/// untouched child subtree completely cold by its 32-byte `TreeHash`. Works uniformly across
/// SHA-256, BLAKE3, and Keccak-256.
pub fn fold_cold_roots(
    splits: &[(TreeHash, &dyn BlockReader)],
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
) -> Result<FoldedOrderedRoot, ArcError> {
    let mut stats = ColdFoldStats {
        splits_folded: splits.len(),
        ..Default::default()
    };
    let mut overlay = BTreeMap::new();
    if splits.is_empty() {
        let (root_hash, empty_bytes) = encode_empty_pa3b(alg)?;
        overlay.insert(root_hash, empty_bytes);
        stats.overlay_blocks_created = 1;
        return Ok(FoldedOrderedRoot {
            root_hash,
            overlay,
            stats,
        });
    }
    if splits.len() == 1 {
        stats.cold_subtrees_reused = 1;
        return Ok(FoldedOrderedRoot {
            root_hash: splits[0].0,
            overlay,
            stats,
        });
    }

    let mut iter = splits.iter();
    let &(first_hash, first_reader) = iter.next().expect("non-empty splits");
    let mut acc = ColdFoldNode::Cold {
        hash: first_hash,
        reader: first_reader,
    };
    for &(hash, reader) in iter {
        acc = merge_cold_fold_nodes(
            acc,
            ColdFoldNode::Cold { hash, reader },
            alg,
            opts,
            &mut stats,
        )?;
    }

    let root_hash = finalize_cold_fold_node(acc, alg, &mut overlay, &mut stats)?;
    Ok(FoldedOrderedRoot {
        root_hash,
        overlay,
        stats,
    })
}

/// Construct a self-contained cryptographic range proof for `[start, end)` directly from a cold
/// (or folded multi-split) `PA3B` root over any [`BlockReader`], without hydrating untouched
/// sibling subtrees.
pub fn prove_cold_range<R: BlockReader + ?Sized>(
    root: TreeHash,
    start: Bound<&[u8]>,
    end: Bound<&[u8]>,
    reader: &R,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
) -> Result<OrderedRangeProof, ArcError> {
    let view = ColdOrderedView::new(root, alg, reader, *opts);
    view.prove_range(start, end)
}

// ---------------------------------------------------------------------------
// `FunctorDemand`-Driven Ordered Index Catalog (`OrderedIndexCatalog`)
// ---------------------------------------------------------------------------

/// Specification binding one ordered secondary or spatial index to a [`DerivationId`], its
/// declared input [`RegionMask`], its storage index name (for native [`OrderedReader`] /
/// [`OrderedWriter`] acceleration), and its canonical [`AlgorithmId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderedIndexSpec {
    pub index_name: String,
    pub derivation_id: DerivationId,
    pub input_mask: RegionMask,
    pub algorithm: AlgorithmId,
}

impl OrderedIndexSpec {
    /// Construct an [`OrderedIndexSpec`] deriving a deterministic [`DerivationId`] from
    /// `(index_name, algorithm)`.
    pub fn new(
        index_name: impl Into<String>,
        input_mask: RegionMask,
        algorithm: AlgorithmId,
    ) -> Self {
        let index_name = index_name.into();
        let deriv_key = format!("ordered-index:{index_name}:alg:{}", algorithm.as_u8());
        Self {
            derivation_id: DerivationId::from_name(&deriv_key),
            index_name,
            input_mask,
            algorithm,
        }
    }

    /// Override the derived [`DerivationId`] with an explicit pinned identifier.
    pub fn with_derivation_id(mut self, derivation_id: DerivationId) -> Self {
        self.derivation_id = derivation_id;
        self
    }
}

/// Staged result of applying a demanded [`OrderedDelta`] into a [`WriteTransaction`].
///
/// Pass to [`OrderedIndexCatalog::apply_committed`] strictly **after** `tx.commit(sync)` succeeds
/// so in-memory root tracking never outruns durable storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedOrderedIndexCommit {
    pub derivation_id: DerivationId,
    pub new_root: TreeHash,
    pub stats: ColdOrderedMutationStats,
}

/// Demand-driven ordered index lifecycle and incremental maintenance controller backed by
/// [`FunctorDemand`].
///
/// Connects the full ProtoArc ordered-index loop without holding full tries in RAM:
/// 1. [`FunctorDemand`] tracks active consumers over the field-region poset (`register` /
///    `release` / `affected_derivations`).
/// 2. [`OrderedDelta::commit_cold_into_tx`] updates only the `O(|delta| * log_16 N)` modified
///    `PA3B` spine from the prior root.
/// 3. Native [`OrderedWriter`] (Redb, SQLite, Fjall) mirrors the exact delta and canonical root
///    watermark atomically in the same transaction.
/// 4. [`SnapshotOrderedView`] serves live queries directly from native [`OrderedReader`] scans
///    while falling back transparently to [`ColdOrderedView`] on historical Cuts.
#[derive(Clone, Debug, Default)]
pub struct OrderedIndexCatalog {
    demand: FunctorDemand,
    specs: BTreeMap<DerivationId, OrderedIndexSpec>,
    roots: BTreeMap<DerivationId, TreeHash>,
}

impl OrderedIndexCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrow the underlying [`FunctorDemand`] tracker.
    pub fn demand(&self) -> &FunctorDemand {
        &self.demand
    }

    /// Register demand for `spec`, returning `(derivation_id, newly_demanded_region)` (`0 -> 1`).
    pub fn register(&mut self, mut spec: OrderedIndexSpec) -> (DerivationId, RegionMask) {
        let id = spec.derivation_id;
        let newly_demanded = self.demand.register(&spec.input_mask, id);
        spec.input_mask = self.demand.region_for(id);
        self.specs.insert(id, spec);
        (id, newly_demanded)
    }

    /// Release one consumer's demand for `id` over `region` (`1 -> 0` transitions are returned).
    ///
    /// When no region demands `id` any longer, its tracked root and spec are cleared.
    pub fn release_region(&mut self, id: DerivationId, region: &RegionMask) -> RegionMask {
        let released = self.demand.release(region, id);
        let remaining = self.demand.region_for(id);
        if remaining.is_empty() {
            self.specs.remove(&id);
            self.roots.remove(&id);
        } else if let Some(spec) = self.specs.get_mut(&id) {
            spec.input_mask = remaining;
        }
        released
    }

    /// Convenience 1:1 counterpart to [`Self::register`]: releases `spec.input_mask` once for `id`.
    pub fn release(&mut self, id: DerivationId) -> Option<RegionMask> {
        let mask = self.specs.get(&id)?.input_mask.clone();
        Some(self.release_region(id, &mask))
    }

    /// Returns `true` if `id` currently has positive [`FunctorDemand`].
    pub fn is_demanded(&self, id: DerivationId) -> bool {
        !self.demand.region_for(id).is_empty()
    }

    /// Look up the [`OrderedIndexSpec`] for an actively demanded `id`.
    pub fn spec(&self, id: DerivationId) -> Option<&OrderedIndexSpec> {
        self.specs.get(&id)
    }

    /// Look up the last durably committed canonical root for `id`.
    pub fn root(&self, id: DerivationId) -> Option<TreeHash> {
        self.roots.get(&id).copied()
    }

    /// Seed a persisted root for an already-registered `id` (for example after reopening a store).
    pub fn set_root(&mut self, id: DerivationId, root: TreeHash) {
        if self.specs.contains_key(&id) {
            self.roots.insert(id, root);
        }
    }

    /// All actively demanded indexes whose declared input [`RegionMask`] intersects `write_mask`.
    pub fn affected_indexes(&self, write_mask: &RegionMask) -> BTreeMap<DerivationId, RegionMask> {
        self.demand.affected_derivations(write_mask)
    }

    /// Plan a reusable [`ColdOrderedPatch`] (with optional GC leaf-child extraction) for `id` if
    /// and only if `id` is demanded AND its input [`RegionMask`] intersects `write_mask`.
    ///
    /// Uses the `O(1)` dense u128 [`RegionMask::is_disjoint`] fast path (~1.3 ns) so disjoint
    /// writes allocate zero maps and touch zero `PA3B` blocks. Replicated leaders can plan once
    /// and stage the returned [`ColdOrderedPatch`] across all replicas.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_delta_with_leaf_children<R, F>(
        &self,
        id: DerivationId,
        write_mask: &RegionMask,
        delta: &OrderedDelta,
        alg: &dyn HasherAlg,
        reader: &R,
        opts: &DecodeOptions,
        extract_leaf_children: F,
    ) -> Result<Option<(ColdOrderedPatch, StagedOrderedIndexCommit)>, ArcError>
    where
        R: BlockReader + ?Sized,
        F: FnMut(&[u8], &mut Vec<TreeHash>),
    {
        let Some(spec) = self.specs.get(&id) else {
            return Ok(None);
        };
        if write_mask.is_empty() || spec.input_mask.is_disjoint(write_mask) {
            return Ok(None);
        }
        if alg.algorithm_id() != spec.algorithm {
            return Err(ArcError::MissingAlgorithmHash {
                algorithm: spec.algorithm,
            });
        }
        let prev_root = self.roots.get(&id).copied();
        let patch = delta.plan_cold_patch_with_leaf_children(
            prev_root,
            alg,
            reader,
            opts,
            extract_leaf_children,
        )?;
        let staged = StagedOrderedIndexCommit {
            derivation_id: id,
            new_root: patch.new_root,
            stats: patch.stats,
        };
        Ok(Some((patch, staged)))
    }

    /// Stage a cold-spine `PA3B` update + atomic native [`OrderedWriter`] mirror for `id` if and
    /// only if `id` is demanded AND its input mask intersects `write_mask`.
    ///
    /// Returns `Ok(None)` in ~1.3 ns with zero block reads and zero writes when `id` is undemanded
    /// or disjoint from `write_mask`. Call [`Self::apply_committed`] strictly after `tx.commit`
    /// succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_delta_into_tx<R, Tx>(
        &self,
        id: DerivationId,
        write_mask: &RegionMask,
        delta: &OrderedDelta,
        alg: &dyn HasherAlg,
        reader: &R,
        tx: &mut Tx,
        opts: &DecodeOptions,
    ) -> Result<Option<StagedOrderedIndexCommit>, ArcError>
    where
        R: BlockReader + ?Sized,
        Tx: WriteTransaction + ?Sized,
    {
        let Some((patch, staged)) = self.plan_delta_with_leaf_children(
            id,
            write_mask,
            delta,
            alg,
            reader,
            opts,
            |_, _| {},
        )?
        else {
            return Ok(None);
        };
        let index_name = &self.specs[&id].index_name;
        patch.stage_with_delta_into_tx(index_name, delta, tx)?;
        Ok(Some(staged))
    }

    /// Advance the tracked durable root after `tx.commit(sync)` succeeds.
    pub fn apply_committed(&mut self, staged: StagedOrderedIndexCommit) {
        if self.specs.contains_key(&staged.derivation_id) {
            self.roots.insert(staged.derivation_id, staged.new_root);
        }
    }

    /// Open an auto-dispatching [`SnapshotOrderedView`] for `id` at its current tracked root
    /// (accelerated natively by Redb/SQLite/Fjall when watermarks match; cold `PA3B` fallback
    /// otherwise).
    pub fn open_view<'a, S: SnapshotView + ?Sized>(
        &'a self,
        snap: &'a S,
        id: DerivationId,
        alg: &'a dyn HasherAlg,
        opts: DecodeOptions,
    ) -> Result<Option<SnapshotOrderedView<'a, S>>, ArcError> {
        let Some(spec) = self.specs.get(&id) else {
            return Ok(None);
        };
        let Some(root) = self.roots.get(&id).copied() else {
            return Ok(None);
        };
        let view = SnapshotOrderedView::open(snap, &spec.index_name, root, alg, opts)?;
        Ok(Some(view))
    }

    /// Open an auto-dispatching [`SnapshotOrderedView`] sharing `cache` across cold fallback scans.
    pub fn open_view_with_cache<'a, S: SnapshotView + ?Sized>(
        &'a self,
        snap: &'a S,
        id: DerivationId,
        alg: &'a dyn HasherAlg,
        opts: DecodeOptions,
        cache: Arc<OrderedBucketCache>,
    ) -> Result<Option<SnapshotOrderedView<'a, S>>, ArcError> {
        let Some(spec) = self.specs.get(&id) else {
            return Ok(None);
        };
        let Some(root) = self.roots.get(&id).copied() else {
            return Ok(None);
        };
        let view =
            SnapshotOrderedView::open_with_cache(snap, &spec.index_name, root, alg, opts, cache)?;
        Ok(Some(view))
    }
}
