//! Balanced 4-ary `MerkleCollection` and encapsulated persistent `MerkleMap`.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, CollectionProof, HasherAlg, KeyedMapAbsenceProof,
    KeyedMapInclusionProof, KeyedMapSiblingProof, KeyedMapStep, KeyedMapUpdateWitness, MapKey,
    NodeKind, ProofValue, RedactionMode, Sha256Alg, TreeHash, keyed_map_radix,
};

use crate::diff::{EditOp, FieldDiff, FieldEdit};
use crate::digest::{hash_collection_root, provisional_chunk_config};
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode, check_value_mode};
use crate::path::{FieldPath, PathStep};
use crate::proof::proof_value_from_field;
use crate::value::FieldValue;

/// Arity (branching factor) of each internal `MerkleCollection` bucket node.
pub const MERKLE_ARITY: usize = 4;

/// A fixed-length balanced 4-ary Merkle collection of [`ProtoNode`] leaves.
#[derive(Debug, Clone)]
pub struct MerkleCollection {
    root: Option<ProtoArc>,
    len: usize,
}

impl PartialEq for MerkleCollection {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.tree_hash() == other.tree_hash()
    }
}

impl Eq for MerkleCollection {}

impl MerkleCollection {
    /// Construct an empty `MerkleCollection` (`len == 0`).
    pub fn empty() -> Self {
        Self { root: None, len: 0 }
    }

    /// Build a balanced 4-ary Merkle collection over `leaves`. The collection is mode
    /// `NONE` (SPEC §4.2): a leaf of another mode is refused with
    /// [`ArcError::RedactionModeMismatch`].
    pub fn from_leaves(leaves: Vec<ProtoNode>) -> Result<Self, ArcError> {
        build_4ary_merkle_tree(leaves)
    }

    /// Number of leaves in this collection.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the collection has no leaves.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The underlying 4-ary bucket [`ProtoArc`], or `None` when empty.
    pub fn root(&self) -> Option<&ProtoArc> {
        self.root.as_ref()
    }

    /// Domain-separated SHA-256 collection root [`TreeHash`].
    pub fn tree_hash(&self) -> TreeHash {
        hash_collection_root(self.len, self.root.as_ref().map(ProtoArc::tree_hash))
    }

    /// Domain-separated collection root [`TreeHash`] under `alg`.
    pub fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        let inner = match &self.root {
            None => None,
            Some(r) => Some(r.root_hash(alg)?),
        };
        Ok(alg.hash_collection_root(self.len, inner)?)
    }

    /// Compute the validated [`FieldPath`] addressing `leaf_tail` inside leaf `index`.
    pub fn path(&self, index: usize, leaf_tail: &[PathStep]) -> Result<FieldPath, ArcError> {
        merkle_4ary_path(self.len, index, leaf_tail)
    }

    /// Read the field value at `leaf_tail` inside leaf `index`.
    pub fn get(
        &self,
        index: usize,
        leaf_tail: &[PathStep],
    ) -> Result<Option<&FieldValue>, ArcError> {
        let path = self.path(index, leaf_tail)?;
        let Some(root) = &self.root else {
            return Err(ArcError::IndexOutOfBounds { index, len: 0 });
        };
        root.get(&path)
    }

    /// Copy-on-write fork applying a single edit at `leaf_tail` inside leaf `index`.
    pub fn fork_leaf(
        &self,
        index: usize,
        leaf_tail: &[PathStep],
        op: EditOp,
    ) -> Result<Self, ArcError> {
        let path = self.path(index, leaf_tail)?;
        let Some(root) = &self.root else {
            return Err(ArcError::IndexOutOfBounds { index, len: 0 });
        };
        let next_root = root.fork(&FieldDiff::new(vec![FieldEdit { path, op }]))?;
        Ok(Self {
            root: Some(next_root),
            len: self.len,
        })
    }

    /// Copy-on-write fork applying a batch of `(index, leaf_tail, op)` edits in one pass.
    pub fn fork_batch(&self, edits: &[(usize, &[PathStep], EditOp)]) -> Result<Self, ArcError> {
        if edits.is_empty() {
            return Ok(self.clone());
        }
        let Some(root) = &self.root else {
            return Err(ArcError::IndexOutOfBounds {
                index: edits[0].0,
                len: 0,
            });
        };
        let mut diff = FieldDiff::default();
        for (idx, tail, op) in edits {
            let path = self.path(*idx, tail)?;
            diff.push(FieldEdit {
                path,
                op: op.clone(),
            });
        }
        let next_root = root.fork(&diff)?;
        Ok(Self {
            root: Some(next_root),
            len: self.len,
        })
    }

    /// Construct a self-contained SHA-256 [`CollectionProof`] for `leaf_tail` inside leaf `index`.
    pub fn prove(
        &self,
        index: usize,
        leaf_tail: &[PathStep],
    ) -> Result<CollectionProof<TreeHash>, ArcError> {
        self.prove_with(index, leaf_tail, &Sha256Alg::new())
    }

    /// Construct a self-contained [`CollectionProof`] under `alg`.
    pub fn prove_with(
        &self,
        index: usize,
        leaf_tail: &[PathStep],
        alg: &dyn HasherAlg,
    ) -> Result<CollectionProof<TreeHash>, ArcError> {
        let path = self.path(index, leaf_tail)?;
        let Some(root) = &self.root else {
            return Err(ArcError::IndexOutOfBounds { index, len: 0 });
        };
        let root_hash = root.root_hash(alg)?;
        let proof = root.prove_with(&path, alg)?;
        Ok(CollectionProof {
            len: self.len,
            root_hash,
            proof,
        })
    }
}

/// Build a balanced 4-ary Merkle collection over `leaves`. The collection's buckets are mode
/// `NONE` (SPEC §4.2), so a leaf of another mode is refused with
/// [`ArcError::RedactionModeMismatch`] rather than put under a root it cannot hash in.
pub fn build_4ary_merkle_tree(leaves: Vec<ProtoNode>) -> Result<MerkleCollection, ArcError> {
    let len = leaves.len();
    if len == 0 {
        return Ok(MerkleCollection::empty());
    }
    if let Some(leaf) = leaves.iter().find(|l| l.mode() != RedactionMode::None) {
        return Err(ArcError::RedactionModeMismatch {
            expected: RedactionMode::None,
            found: leaf.mode(),
        });
    }

    let mut level: Vec<Arc<ProtoNode>> = leaves.into_iter().map(Arc::new).collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(MERKLE_ARITY));
        let mut iter = level.into_iter();
        loop {
            let mut fields = BTreeMap::new();
            for slot in 1..=(MERKLE_ARITY as u32) {
                match iter.next() {
                    Some(child) => {
                        fields.insert(slot, FieldValue::Message(NodeRef::Hot(child)));
                    }
                    None => break,
                }
            }
            if fields.is_empty() {
                break;
            }
            next.push(Arc::new(ProtoNode::new_bucket(RedactionMode::None, fields)));
        }
        level = next;
    }

    Ok(MerkleCollection {
        root: Some(ProtoArc::from_node(level.pop().expect("non-empty level"))),
        len,
    })
}

/// Compute the [`FieldPath`] addressing `leaf_tail` inside leaf `index` of a 4-ary
/// Merkle collection over `total_leaves` leaves.
pub fn merkle_4ary_path(
    total_leaves: usize,
    index: usize,
    leaf_tail: &[PathStep],
) -> Result<FieldPath, ArcError> {
    if index >= total_leaves {
        return Err(ArcError::IndexOutOfBounds {
            index,
            len: total_leaves,
        });
    }
    let height = merkle_4ary_height(total_leaves);
    let mut steps = Vec::with_capacity(height + leaf_tail.len());

    for level in (0..height).rev() {
        let shift = 2 * level;
        let slot = ((index >> shift) & 0x3) as u32 + 1;
        steps.push(PathStep::field(slot));
    }

    steps.extend_from_slice(leaf_tail);
    Ok(FieldPath::new(steps))
}

fn merkle_4ary_height(total_leaves: usize) -> usize {
    if total_leaves <= 1 {
        return 0;
    }
    let mut height = 0usize;
    let mut capacity = 1usize;
    while capacity < total_leaves {
        capacity = capacity.saturating_mul(MERKLE_ARITY);
        height += 1;
    }
    height
}

// ── Encapsulated Persistent Keyed Map (`MerkleMap`) ─────────────────────────
//
// Compact, commitment-preserving 16-way radix trie (`u16` bitmap + `Box<[Arc<MapTree>]>`):
// - Precomputes the 32-byte SHA-256 routing digest ONCE per key (`routing_digest`).
// - Stores single-entry leaves inline (`SingleLeaf`) with zero `BTreeMap` allocation.
// - Eliminates duplicate `ProtoNode` allocations per node by hashing directly via a
//   zero-allocation `NodeView<TreeHash>` matching `NodeKind::Bucket`, `RedactionMode::None`
//   bit-for-bit, with per-algorithm hash caching.
// - `fork_batch` sorts edits once by `(routing_digest, key)` and recurses over contiguous
//   nibble slices with zero intermediate `BTreeMap` allocations.

use protoarc_rule::{
    FieldVisitor, MapEntryVisitor, MapView, NodeView, UnknownVisitor, hash_node_dyn,
};
use std::sync::{OnceLock, RwLock};

#[inline]
fn routing_digest(key: &MapKey) -> [u8; 32] {
    keyed_map_radix::<protoarc_rule::Sha256Hasher>(key)
}

#[inline]
fn nibble_at(digest: &[u8; 32], depth: usize) -> u8 {
    let b = digest[depth >> 1];
    if (depth & 1) == 0 { b >> 4 } else { b & 0x0f }
}

/// Compact bitmap-indexed child table (`u16` bitmap + dense `Box<[Arc<MapTree>]>`).
#[derive(Debug, Clone)]
struct CompactChildren {
    bitmap: u16,
    slots: Box<[Arc<MapTree>]>,
}

impl CompactChildren {
    #[inline]
    fn len(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    fn get(&self, nib: u8) -> Option<&Arc<MapTree>> {
        let bit = 1u16 << nib;
        if (self.bitmap & bit) == 0 {
            None
        } else {
            let idx = (self.bitmap & (bit - 1)).count_ones() as usize;
            Some(&self.slots[idx])
        }
    }

    fn iter(&self) -> impl Iterator<Item = (u8, &Arc<MapTree>)> {
        let mut bm = self.bitmap;
        let slots = &self.slots;
        let mut idx = 0usize;
        std::iter::from_fn(move || {
            if bm == 0 {
                return None;
            }
            let nib = bm.trailing_zeros() as u8;
            bm &= bm - 1;
            let child = &slots[idx];
            idx += 1;
            Some((nib, child))
        })
    }

    fn with_set(&self, nib: u8, child: Arc<MapTree>) -> Self {
        let bit = 1u16 << nib;
        let idx = (self.bitmap & (bit - 1)).count_ones() as usize;
        if (self.bitmap & bit) != 0 {
            let mut next: Vec<Arc<MapTree>> = self.slots.to_vec();
            next[idx] = child;
            Self {
                bitmap: self.bitmap,
                slots: next.into_boxed_slice(),
            }
        } else {
            let mut next = Vec::with_capacity(self.slots.len() + 1);
            next.extend_from_slice(&self.slots[..idx]);
            next.push(child);
            next.extend_from_slice(&self.slots[idx..]);
            Self {
                bitmap: self.bitmap | bit,
                slots: next.into_boxed_slice(),
            }
        }
    }

    fn with_removed(&self, nib: u8) -> Self {
        let bit = 1u16 << nib;
        if (self.bitmap & bit) == 0 {
            return self.clone();
        }
        let idx = (self.bitmap & (bit - 1)).count_ones() as usize;
        let mut next = Vec::with_capacity(self.slots.len() - 1);
        next.extend_from_slice(&self.slots[..idx]);
        next.extend_from_slice(&self.slots[idx + 1..]);
        Self {
            bitmap: self.bitmap & !bit,
            slots: next.into_boxed_slice(),
        }
    }
}

// Most maps use only SHA-256. Allocate other digest tables on first use.
// Never hold a cache guard while resolving children or calling a user hasher.
#[derive(Debug, Default)]
struct MapHashes {
    sha: OnceLock<TreeHash>,
    others: OnceLock<Box<RwLock<BTreeMap<AlgorithmId, TreeHash>>>>,
}
impl MapHashes {
    fn get(&self, id: AlgorithmId) -> Option<TreeHash> {
        if id == AlgorithmId::SHA256 {
            self.sha.get().copied()
        } else {
            self.others.get()?.read().unwrap().get(&id).copied()
        }
    }
    fn put(&self, id: AlgorithmId, h: TreeHash) {
        if id == AlgorithmId::SHA256 {
            let _ = self.sha.set(h);
        } else {
            self.others
                .get_or_init(Default::default)
                .write()
                .unwrap()
                .insert(id, h);
        }
    }
}

#[derive(Debug)]
enum MapTree {
    SingleLeaf {
        digest: [u8; 32],
        key: MapKey,
        value: FieldValue,
        cache: MapHashes,
    },
    MultiLeaf {
        entries: BTreeMap<MapKey, FieldValue>,
        cache: MapHashes,
    },
    Internal {
        children: CompactChildren,
        count: usize,
        cache: MapHashes,
    },
    Cold {
        hash: TreeHash,
    },
}

/// Zero-allocation `NodeView<TreeHash>` for a `MapTree::Internal` bucket node,
/// producing the exact canonical `NodeKind::Bucket`, `RedactionMode::None` commitment.
struct InternalBucketView<'a> {
    bitmap: u16,
    hashes: &'a [TreeHash],
}

impl NodeView<TreeHash> for InternalBucketView<'_> {
    fn kind(&self) -> NodeKind {
        NodeKind::Bucket
    }
    fn field_count(&self) -> usize {
        self.hashes.len()
    }
    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        let mut bm = self.bitmap;
        let mut idx = 0usize;
        while bm != 0 {
            let nib = bm.trailing_zeros();
            bm &= bm - 1;
            visitor.visit_message_digest(nib + 2, self.hashes[idx])?;
            idx += 1;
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

/// Zero-allocation `MapView<TreeHash>` for a single-entry leaf bucket (field 1).
struct SingleEntryMapView<'a> {
    key: &'a MapKey,
    value: &'a FieldValue,
    alg: &'a dyn HasherAlg,
    child_hash: Option<TreeHash>,
}

impl MapView<TreeHash> for SingleEntryMapView<'_> {
    fn len(&self) -> usize {
        1
    }
    fn visit_entries<V: MapEntryVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        visitor.begin_entry(self.key.as_ref())?;
        if let Some(h) = self.child_hash {
            return visitor.visit_message_digest(h);
        }
        crate::node::visit_tree_value(self.value, self.alg, None, visitor)
    }
}

struct SingleLeafBucketView<'a> {
    key: &'a MapKey,
    value: &'a FieldValue,
    alg: &'a dyn HasherAlg,
    child_hash: Option<TreeHash>,
}

impl NodeView<TreeHash> for SingleLeafBucketView<'_> {
    fn kind(&self) -> NodeKind {
        NodeKind::Bucket
    }
    fn field_count(&self) -> usize {
        1
    }
    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        visitor.visit_map(
            1,
            &SingleEntryMapView {
                key: self.key,
                value: self.value,
                alg: self.alg,
                child_hash: self.child_hash,
            },
        )
    }
    fn unknown_count(&self) -> usize {
        0
    }
    fn visit_unknown<V: UnknownVisitor>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

impl MapTree {
    #[inline]
    fn count(&self) -> usize {
        match self {
            Self::SingleLeaf { .. } => 1,
            Self::MultiLeaf { entries, .. } => entries.len(),
            Self::Internal { count, .. } => *count,
            Self::Cold { .. } => 1,
        }
    }

    fn hash_for(
        &self,
        alg: &dyn HasherAlg,
        chunk_config: ChunkTreeConfig,
    ) -> Result<TreeHash, ArcError> {
        let id = alg.algorithm_id();
        if let Self::Cold { hash } = self {
            if hash.algorithm_id() == id {
                return Ok(*hash);
            }
            return Err(ArcError::MissingAlgorithmHash { algorithm: id });
        }
        let cache = match self {
            Self::SingleLeaf { cache, .. }
            | Self::MultiLeaf { cache, .. }
            | Self::Internal { cache, .. } => cache,
            Self::Cold { .. } => unreachable!(),
        };
        if let Some(h) = cache.get(id) {
            return Ok(h);
        }
        let h = self.hash_uncached(alg, chunk_config)?;
        cache.put(id, h);
        Ok(h)
    }

    fn hash_uncached(
        &self,
        alg: &dyn HasherAlg,
        chunk_config: ChunkTreeConfig,
    ) -> Result<TreeHash, ArcError> {
        match self {
            Self::Cold { hash } => {
                if hash.algorithm_id() == alg.algorithm_id() {
                    Ok(*hash)
                } else {
                    Err(ArcError::MissingAlgorithmHash {
                        algorithm: alg.algorithm_id(),
                    })
                }
            }
            Self::SingleLeaf { key, value, .. } => {
                let child_hash = match value {
                    FieldValue::Message(nref) => Some(nref.hash_for(alg)?),
                    FieldValue::ColdBytes(c) | FieldValue::ColdString(c) => {
                        if c.get(alg.algorithm_id()).is_none() {
                            return Err(ArcError::MissingAlgorithmHash {
                                algorithm: alg.algorithm_id(),
                            });
                        }
                        None
                    }
                    FieldValue::Stub(s) => {
                        if s.get(alg.algorithm_id()).is_none() {
                            return Err(ArcError::MissingAlgorithmHash {
                                algorithm: alg.algorithm_id(),
                            });
                        }
                        None
                    }
                    _ => None,
                };
                let h = hash_node_dyn(
                    alg,
                    &chunk_config,
                    RedactionMode::None,
                    &SingleLeafBucketView {
                        key,
                        value,
                        alg,
                        child_hash,
                    },
                )?;

                Ok(h)
            }
            Self::MultiLeaf { entries, .. } => {
                let mut fields = BTreeMap::new();
                fields.insert(1u32, FieldValue::map(entries.clone()));
                let node = ProtoNode::with_chunk_config(
                    NodeKind::Bucket,
                    RedactionMode::None,
                    fields,
                    Vec::new(),
                    chunk_config,
                )?;
                let h = node.hash_for(alg)?;

                Ok(h)
            }
            Self::Internal { children, .. } => {
                let mut hashes = [TreeHash::ZERO; 16];
                let n = children.slots.len();
                for (hash, child) in hashes.iter_mut().zip(&children.slots) {
                    *hash = child.hash_for(alg, chunk_config)?;
                }
                let h = hash_node_dyn(
                    alg,
                    &chunk_config,
                    RedactionMode::None,
                    &InternalBucketView {
                        bitmap: children.bitmap,
                        hashes: &hashes[..n],
                    },
                )?;

                Ok(h)
            }
        }
    }

    fn dehydrate_into<S: crate::store::BlockStore + ?Sized>(
        &self,
        alg: &dyn HasherAlg,
        chunk_config: ChunkTreeConfig,
        batch: &mut crate::store::DehydrateBatch<'_, S>,
    ) -> Result<TreeHash, ArcError> {
        let hash = self.hash_for(alg, chunk_config)?;
        if batch.contains(&hash)? {
            return Ok(hash);
        }
        let block = match self {
            Self::Cold { hash } => {
                // Untouched cold radix-16 subtrie is already persisted in `store`.
                return Ok(*hash);
            }
            Self::SingleLeaf { key, value, .. } => {
                crate::store::dehydrate_value_into(value, &chunk_config, alg, batch)?;
                let child_hash = match value {
                    FieldValue::Message(nref) => Some(nref.hash_for(alg)?),
                    _ => None,
                };
                protoarc_rule::encode_node_block_with(
                    alg,
                    &SingleLeafBucketView {
                        key,
                        value,
                        alg,
                        child_hash,
                    },
                    &chunk_config,
                    RedactionMode::None,
                )?
            }
            Self::MultiLeaf { entries, .. } => {
                for v in entries.values() {
                    crate::store::dehydrate_value_into(v, &chunk_config, alg, batch)?;
                }
                let mut fields = BTreeMap::new();
                fields.insert(1u32, FieldValue::map(entries.clone()));
                let node = ProtoNode::with_chunk_config(
                    NodeKind::Bucket,
                    RedactionMode::None,
                    fields,
                    Vec::new(),
                    chunk_config,
                )?;
                crate::store::encode_node_block_with(alg, &node)?
            }
            Self::Internal { children, .. } => {
                let mut hashes = [TreeHash::ZERO; 16];
                let n = children.slots.len();
                for (h_slot, child) in hashes.iter_mut().zip(&children.slots) {
                    *h_slot = child.dehydrate_into(alg, chunk_config, batch)?;
                }
                protoarc_rule::encode_node_block_with(
                    alg,
                    &InternalBucketView {
                        bitmap: children.bitmap,
                        hashes: &hashes[..n],
                    },
                    &chunk_config,
                    RedactionMode::None,
                )?
            }
        };
        batch.push(hash, block)?;
        Ok(hash)
    }

    fn load_from_store(
        hash: TreeHash,
        alg: &dyn HasherAlg,
        store: &(impl crate::store::BlockStore + ?Sized),
        opts: &crate::store::DecodeOptions,
        depth: usize,
    ) -> Result<Arc<Self>, ArcError> {
        if depth > 64 {
            return Err(ArcError::DecodeBlock(
                "radix-16 map depth exceeds 64 nibbles".into(),
            ));
        }
        let bytes = store
            .get(&hash)
            .map_err(|e| ArcError::Store(e.to_string()))?
            .ok_or(ArcError::MissingBlock(hash))?;
        if opts.verify_hash {
            match protoarc_rule::verify_stored_block(hash, &bytes, alg, RedactionMode::None) {
                Ok(NodeKind::Bucket) => {}
                Ok(other) => {
                    return Err(ArcError::DecodeBlock(format!(
                        "expected Bucket block in radix-16 map, found {other:?}"
                    )));
                }
                Err(protoarc_rule::RuleError::BlockDigestMismatch) => {
                    let actual = protoarc_rule::hash_node_block_body(
                        alg,
                        NodeKind::Bucket,
                        RedactionMode::None,
                        &bytes[4..],
                    )
                    .map_err(crate::store::decode_error)?;
                    return Err(ArcError::CorruptBlock {
                        expected: hash,
                        actual,
                    });
                }
                Err(e) => return Err(crate::store::decode_error(e)),
            }
        }
        let decoded = protoarc_rule::decode_node_block(&bytes, opts.max_depth)
            .map_err(crate::store::decode_error)?;
        if decoded.kind != NodeKind::Bucket || decoded.mode != RedactionMode::None {
            return Err(ArcError::DecodeBlock(
                "radix-16 map node must be a NONE Bucket block".into(),
            ));
        }
        let alg_id = alg.algorithm_id();
        let cache = MapHashes::default();
        cache.put(alg_id, hash);

        if decoded.fields.len() == 1
            && let Some((1, protoarc_rule::DecodedValue::Map(entries))) =
                decoded.fields.into_iter().next()
        {
            if entries.is_empty() {
                return Err(ArcError::DecodeBlock("empty radix-16 map leaf".into()));
            }
            if entries.len() == 1 {
                let (k, v) = entries.into_iter().next().unwrap();
                let fv = crate::store::field_value_from_decoded(v, alg_id);
                let digest = routing_digest(&k);
                return Ok(Arc::new(Self::SingleLeaf {
                    digest,
                    key: k,
                    value: fv,
                    cache,
                }));
            }
            let map: BTreeMap<MapKey, FieldValue> = entries
                .into_iter()
                .map(|(k, v)| (k, crate::store::field_value_from_decoded(v, alg_id)))
                .collect();
            return Ok(Arc::new(Self::MultiLeaf {
                entries: map,
                cache,
            }));
        }

        // Re-decode cleanly to iterate internal slots (2..=17 -> nibble 0..=15).
        let decoded = protoarc_rule::decode_node_block(&bytes, opts.max_depth)
            .map_err(crate::store::decode_error)?;
        let mut bitmap = 0u16;
        let mut slots = Vec::with_capacity(decoded.fields.len());
        let mut count = 0usize;
        for (fnum, val) in decoded.fields {
            if !(2..=17).contains(&fnum) {
                return Err(ArcError::DecodeBlock(format!(
                    "invalid radix-16 internal slot field {fnum}"
                )));
            }
            let nib = (fnum - 2) as u8;
            let protoarc_rule::DecodedValue::Message(child_arr) = val else {
                return Err(ArcError::DecodeBlock(
                    "radix-16 internal slot must be a message digest".into(),
                ));
            };
            let child_hash = TreeHash::with_algorithm_id(alg_id, child_arr);
            let child = Self::load_from_store(child_hash, alg, store, opts, depth + 1)?;
            bitmap |= 1u16 << nib;
            count += child.count();
            slots.push(child);
        }
        if slots.is_empty() {
            return Err(ArcError::DecodeBlock("empty radix-16 internal node".into()));
        }
        Ok(Arc::new(Self::Internal {
            children: CompactChildren {
                bitmap,
                slots: slots.into_boxed_slice(),
            },
            count,
            cache,
        }))
    }

    /// Decode a single `PA3B` bucket from `store`, keeping all child slots of an `Internal`
    /// bucket as `MapTree::Cold { hash }` so untouched subtries consume zero RAM and zero I/O.
    fn load_shallow_from_store(
        hash: TreeHash,
        alg: &dyn HasherAlg,
        store: &(impl crate::store::BlockStore + ?Sized),
        opts: &crate::store::DecodeOptions,
        depth: usize,
    ) -> Result<Arc<Self>, ArcError> {
        if depth > 64 {
            return Err(ArcError::DecodeBlock(
                "radix-16 map depth exceeds 64 nibbles".into(),
            ));
        }
        let bytes = store
            .get(&hash)
            .map_err(|e| ArcError::Store(e.to_string()))?
            .ok_or(ArcError::MissingBlock(hash))?;
        if opts.verify_hash {
            match protoarc_rule::verify_stored_block(hash, &bytes, alg, RedactionMode::None) {
                Ok(NodeKind::Bucket) => {}
                Ok(other) => {
                    return Err(ArcError::DecodeBlock(format!(
                        "expected Bucket block in radix-16 map, found {other:?}"
                    )));
                }
                Err(protoarc_rule::RuleError::BlockDigestMismatch) => {
                    let actual = protoarc_rule::hash_node_block_body(
                        alg,
                        NodeKind::Bucket,
                        RedactionMode::None,
                        &bytes[4..],
                    )
                    .map_err(crate::store::decode_error)?;
                    return Err(ArcError::CorruptBlock {
                        expected: hash,
                        actual,
                    });
                }
                Err(e) => return Err(crate::store::decode_error(e)),
            }
        }
        let decoded = protoarc_rule::decode_node_block(&bytes, opts.max_depth)
            .map_err(crate::store::decode_error)?;
        if decoded.kind != NodeKind::Bucket || decoded.mode != RedactionMode::None {
            return Err(ArcError::DecodeBlock(
                "radix-16 map node must be a NONE Bucket block".into(),
            ));
        }
        let alg_id = alg.algorithm_id();
        let cache = MapHashes::default();
        cache.put(alg_id, hash);

        if decoded.fields.len() == 1
            && let Some((1, protoarc_rule::DecodedValue::Map(entries))) =
                decoded.fields.into_iter().next()
        {
            if entries.is_empty() {
                return Err(ArcError::DecodeBlock("empty radix-16 map leaf".into()));
            }
            if entries.len() == 1 {
                let (k, v) = entries.into_iter().next().unwrap();
                let fv = crate::store::field_value_from_decoded(v, alg_id);
                let digest = routing_digest(&k);
                return Ok(Arc::new(Self::SingleLeaf {
                    digest,
                    key: k,
                    value: fv,
                    cache,
                }));
            }
            let map: BTreeMap<MapKey, FieldValue> = entries
                .into_iter()
                .map(|(k, v)| (k, crate::store::field_value_from_decoded(v, alg_id)))
                .collect();
            return Ok(Arc::new(Self::MultiLeaf {
                entries: map,
                cache,
            }));
        }

        let decoded = protoarc_rule::decode_node_block(&bytes, opts.max_depth)
            .map_err(crate::store::decode_error)?;
        let mut bitmap = 0u16;
        let mut slots = Vec::with_capacity(decoded.fields.len());
        for (fnum, val) in decoded.fields {
            if !(2..=17).contains(&fnum) {
                return Err(ArcError::DecodeBlock(format!(
                    "invalid radix-16 internal slot field {fnum}"
                )));
            }
            let nib = (fnum - 2) as u8;
            let protoarc_rule::DecodedValue::Message(child_arr) = val else {
                return Err(ArcError::DecodeBlock(
                    "radix-16 internal slot must be a message digest".into(),
                ));
            };
            let child_hash = TreeHash::with_algorithm_id(alg_id, child_arr);
            bitmap |= 1u16 << nib;
            slots.push(Arc::new(Self::Cold { hash: child_hash }));
        }
        if slots.is_empty() {
            return Err(ArcError::DecodeBlock("empty radix-16 internal node".into()));
        }
        let count = slots.len();
        Ok(Arc::new(Self::Internal {
            children: CompactChildren {
                bitmap,
                slots: slots.into_boxed_slice(),
            },
            count,
            cache,
        }))
    }

    fn hydrate_all(
        self: &Arc<Self>,
        depth: usize,
        alg: &dyn HasherAlg,
        store: &(impl crate::store::BlockStore + ?Sized),
        opts: &crate::store::DecodeOptions,
    ) -> Result<Arc<Self>, ArcError> {
        let cur = match self.as_ref() {
            Self::Cold { hash } => Self::load_from_store(*hash, alg, store, opts, depth)?,
            _ => Arc::clone(self),
        };
        match cur.as_ref() {
            Self::SingleLeaf { .. } | Self::MultiLeaf { .. } => Ok(cur),
            Self::Internal {
                children, cache, ..
            } => {
                let mut next_slots = Vec::with_capacity(children.slots.len());
                let mut total = 0usize;
                for ch in children.slots.iter() {
                    let h = ch.hydrate_all(depth + 1, alg, store, opts)?;
                    total += h.count();
                    next_slots.push(h);
                }
                let next_cache = MapHashes::default();
                if let Some(h) = cache.get(alg.algorithm_id()) {
                    next_cache.put(alg.algorithm_id(), h);
                }
                Ok(Arc::new(Self::Internal {
                    children: CompactChildren {
                        bitmap: children.bitmap,
                        slots: next_slots.into_boxed_slice(),
                    },
                    count: total,
                    cache: next_cache,
                }))
            }
            Self::Cold { .. } => unreachable!(),
        }
    }

    fn hydrate_key_path(
        self: &Arc<Self>,
        digest: &[u8; 32],
        depth: usize,
        alg: &dyn HasherAlg,
        store: &(impl crate::store::BlockStore + ?Sized),
        opts: &crate::store::DecodeOptions,
    ) -> Result<Arc<Self>, ArcError> {
        let cur = match self.as_ref() {
            Self::Cold { hash } => Self::load_shallow_from_store(*hash, alg, store, opts, depth)?,
            _ => Arc::clone(self),
        };
        match cur.as_ref() {
            Self::SingleLeaf { .. } | Self::MultiLeaf { .. } => Ok(cur),
            Self::Internal {
                children,
                count,
                cache,
            } => {
                let nib = nibble_at(digest, depth);
                let Some(child) = children.get(nib) else {
                    return Ok(cur);
                };
                let next_child = child.hydrate_key_path(digest, depth + 1, alg, store, opts)?;
                if Arc::ptr_eq(&next_child, child) {
                    return Ok(cur);
                }
                let next_children = children.with_set(nib, next_child);
                let next_cache = MapHashes::default();
                if let Some(h) = cache.get(alg.algorithm_id()) {
                    next_cache.put(alg.algorithm_id(), h);
                }
                Ok(Arc::new(Self::Internal {
                    children: next_children,
                    count: *count,
                    cache: next_cache,
                }))
            }
            Self::Cold { .. } => unreachable!(),
        }
    }

    fn from_sorted_entries(
        entries: &mut [([u8; 32], MapKey, FieldValue)],
        depth: usize,
    ) -> Option<Arc<Self>> {
        if entries.is_empty() {
            return None;
        }
        if entries.len() == 1 {
            let (digest, key, value) = (entries[0].0, entries[0].1.clone(), entries[0].2.clone());
            return Some(Arc::new(Self::SingleLeaf {
                digest,
                key,
                value,
                cache: MapHashes::default(),
            }));
        }
        if depth >= 64 {
            let mut map = BTreeMap::new();
            for (_, k, v) in entries.iter() {
                map.insert(k.clone(), v.clone());
            }
            return Some(Arc::new(Self::MultiLeaf {
                entries: map,
                cache: MapHashes::default(),
            }));
        }
        // `entries` is sorted by routing digest, so entries sharing a nibble at `depth` are contiguous!
        let mut bitmap = 0u16;
        let mut slots = Vec::with_capacity(4);
        let mut count = 0usize;
        let mut i = 0usize;
        while i < entries.len() {
            let nib = nibble_at(&entries[i].0, depth);
            let mut j = i + 1;
            while j < entries.len() && nibble_at(&entries[j].0, depth) == nib {
                j += 1;
            }
            if let Some(child) = Self::from_sorted_entries(&mut entries[i..j], depth + 1) {
                count += child.count();
                bitmap |= 1u16 << nib;
                slots.push(child);
            }
            i = j;
        }
        if slots.is_empty() {
            return None;
        }
        Some(Arc::new(Self::Internal {
            children: CompactChildren {
                bitmap,
                slots: slots.into_boxed_slice(),
            },
            count,
            cache: MapHashes::default(),
        }))
    }
}

/// Refuse a value the mode `NONE` buckets of a `MerkleMap` cannot hold (each leaf bucket
/// keeps its entries in field 1).
fn check_map_value(value: &FieldValue) -> Result<(), ArcError> {
    check_value_mode(RedactionMode::None, 1, value)
}

/// Persistent, structurally shared keyed Merkle map with private internal topology.
///
/// The internal map representation is encapsulated and unsettled per `quneiform/protoarc#3`.
#[derive(Debug, Clone)]
pub struct MerkleMap {
    root: Option<Arc<MapTree>>,
    len: usize,
    cold_map_root: Option<TreeHash>,
    chunk_config: ChunkTreeConfig,
}

impl Default for MerkleMap {
    fn default() -> Self {
        Self::empty()
    }
}

impl PartialEq for MerkleMap {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.tree_hash() == other.tree_hash()
    }
}

impl Eq for MerkleMap {}

impl MerkleMap {
    /// Construct an empty `MerkleMap`.
    pub fn empty() -> Self {
        Self {
            root: None,
            len: 0,
            cold_map_root: None,
            chunk_config: provisional_chunk_config(),
        }
    }

    /// Construct a cold `PARC3` v2 `MerkleMap` handle holding only its verified `PA3X` root
    /// digest and entry count; zero `PA3B` bucket blocks are read until a key path is hydrated.
    pub(crate) fn from_cold_map_root(
        target: TreeHash,
        len: usize,
        chunk_config: ChunkTreeConfig,
    ) -> Self {
        Self {
            root: None,
            len,
            cold_map_root: Some(target),
            chunk_config,
        }
    }

    /// Construct a `MerkleMap` from an iterator of `(MapKey, FieldValue)` pairs. The map is
    /// mode `NONE` (SPEC §4.2): a value holding a hot message of another mode is refused with
    /// [`ArcError::RedactionModeMismatch`], and a stub `NONE` cannot commit with
    /// [`ArcError::StubRefused`].
    pub fn from_entries(
        entries: impl IntoIterator<Item = (MapKey, FieldValue)>,
    ) -> Result<Self, ArcError> {
        Self::from_entries_with_chunk_config(entries, provisional_chunk_config())
    }

    /// Construct a `MerkleMap` with an explicit [`ChunkTreeConfig`].
    pub fn from_entries_with_chunk_config(
        entries: impl IntoIterator<Item = (MapKey, FieldValue)>,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        let map: BTreeMap<MapKey, FieldValue> = entries.into_iter().collect();
        map.values().try_for_each(check_map_value)?;
        let len = map.len();
        let mut sorted: Vec<([u8; 32], MapKey, FieldValue)> = map
            .into_iter()
            .map(|(k, v)| (routing_digest(&k), k, v))
            .collect();
        sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let root = MapTree::from_sorted_entries(&mut sorted, 0);
        Ok(Self {
            root,
            len,
            cold_map_root: None,
            chunk_config,
        })
    }

    /// Collect all entries in canonical ascending [`MapKey`] order.
    pub fn collect_entries(&self) -> BTreeMap<MapKey, FieldValue> {
        let mut out = BTreeMap::new();
        if let Some(ref root) = self.root {
            collect_tree_entries(root, &mut out);
        }
        out
    }

    /// Compute the `PARC3` v2 (`MapScheme::Radix16V1`) promoted map root digest under `alg`,
    /// binding `protoarc:v3:map:radix16:v1 || varint(len) || inner_root`.
    pub fn promoted_root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        if let Some(h) = self.cold_map_root
            && h.algorithm_id() == alg.algorithm_id()
        {
            return Ok(h);
        }
        let inner = match &self.root {
            None => None,
            Some(r) => Some(r.hash_for(alg, self.chunk_config)?),
        };
        Ok(protoarc_rule::hash_map_radix16_root_dyn(
            alg,
            self.len,
            inner,
        )?)
    }

    /// Persist this `PARC3` v2 promoted map's `PA3X` root, `PA3B` radix-16 branch/leaf buckets,
    /// and any reachable `Hot` entry values into `batch`, short-circuiting untouched subtrees.
    pub(crate) fn dehydrate_into<S: crate::store::BlockStore + ?Sized>(
        &self,
        alg: &dyn HasherAlg,
        batch: &mut crate::store::DehydrateBatch<'_, S>,
    ) -> Result<TreeHash, ArcError> {
        let root_hash = self.promoted_root_hash(alg)?;
        if batch.contains(&root_hash)? {
            return Ok(root_hash);
        }
        if let Some(ref root) = self.root {
            let inner_hash = root.dehydrate_into(alg, self.chunk_config, batch)?;
            let block = protoarc_rule::encode_map_root_block(self.len, &inner_hash);
            batch.push(root_hash, block)?;
        }
        Ok(root_hash)
    }

    /// Hydrate every remaining `Cold` bucket in this `MerkleMap` from `store`.
    pub fn hydrate_all_with(
        &self,
        alg: &dyn HasherAlg,
        store: &(impl crate::store::BlockStore + ?Sized),
        opts: &crate::store::DecodeOptions,
    ) -> Result<Self, ArcError> {
        if self.root.is_none()
            && let Some(target) = self.cold_map_root
        {
            return Self::hydrate_from_store(
                target,
                self.len,
                alg,
                store,
                opts,
                self.chunk_config,
            );
        }
        let Some(ref root) = self.root else {
            return Ok(self.clone());
        };
        let next_root = root.hydrate_all(0, alg, store, opts)?;
        Ok(Self {
            root: Some(next_root),
            len: self.len,
            cold_map_root: self.cold_map_root,
            chunk_config: self.chunk_config,
        })
    }

    /// Hydrate only the `O(log_16 N)` radix-16 path to `key` from `store`, keeping all untouched
    /// sibling subtries `Cold`.
    pub(crate) fn hydrate_key_path(
        &self,
        key: &MapKey,
        alg: &dyn HasherAlg,
        store: &(impl crate::store::BlockStore + ?Sized),
        opts: &crate::store::DecodeOptions,
    ) -> Result<Self, ArcError> {
        let root = match (&self.root, self.cold_map_root) {
            (Some(r), _) => Arc::clone(r),
            (None, Some(target)) => {
                let alg_id = alg.algorithm_id();
                if target.algorithm_id() != alg_id {
                    return Err(ArcError::DecodeBlock(format!(
                        "map collection algorithm mismatch: expected {alg_id:?}, found {:?}",
                        target.algorithm_id()
                    )));
                }
                let root_bytes = store
                    .get(&target)
                    .map_err(|e| ArcError::Store(e.to_string()))?
                    .ok_or(ArcError::MissingBlock(target))?;
                let body =
                    crate::store::expect_block(&root_bytes, protoarc_rule::BlockKind::MapRoot)?;
                let (len, inner_arr) = protoarc_rule::decode_map_root_body(body)
                    .map_err(crate::store::decode_error)?;
                let inner_hash = TreeHash::with_algorithm_id(alg_id, inner_arr);
                if opts.verify_hash {
                    let actual =
                        protoarc_rule::hash_map_radix16_root_dyn(alg, len, Some(inner_hash))?;
                    if actual != target {
                        return Err(ArcError::CorruptBlock {
                            expected: target,
                            actual,
                        });
                    }
                }
                if len != self.len {
                    return Err(ArcError::DecodeBlock(format!(
                        "map collection {target} holds {len} entries; its parent says {}",
                        self.len
                    )));
                }
                Arc::new(MapTree::Cold { hash: inner_hash })
            }
            (None, None) => return Ok(self.clone()),
        };
        let digest = routing_digest(key);
        let next_root = root.hydrate_key_path(&digest, 0, alg, store, opts)?;
        Ok(Self {
            root: Some(next_root),
            len: self.len,
            cold_map_root: self.cold_map_root,
            chunk_config: self.chunk_config,
        })
    }

    /// Hydrate a `PARC3` v2 promoted map from `store` starting at its `PA3X` root block `target`.
    /// Every `PA3X` and `PA3B` block is digest-verified when `opts.verify_hash` is true; entry
    /// message/blob values remain `Cold` until read.
    #[allow(dead_code)]
    pub(crate) fn hydrate_from_store(
        target: TreeHash,
        expected_len: usize,
        alg: &dyn HasherAlg,
        store: &(impl crate::store::BlockStore + ?Sized),
        opts: &crate::store::DecodeOptions,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        let alg_id = alg.algorithm_id();
        if target.algorithm_id() != alg_id {
            return Err(ArcError::DecodeBlock(format!(
                "map collection algorithm mismatch: expected {alg_id:?}, found {:?}",
                target.algorithm_id()
            )));
        }
        let root_bytes = store
            .get(&target)
            .map_err(|e| ArcError::Store(e.to_string()))?
            .ok_or(ArcError::MissingBlock(target))?;
        let body = crate::store::expect_block(&root_bytes, protoarc_rule::BlockKind::MapRoot)?;
        let (len, inner_arr) =
            protoarc_rule::decode_map_root_body(body).map_err(crate::store::decode_error)?;
        let inner_hash = TreeHash::with_algorithm_id(alg_id, inner_arr);
        if opts.verify_hash {
            let actual = protoarc_rule::hash_map_radix16_root_dyn(alg, len, Some(inner_hash))?;
            if actual != target {
                return Err(ArcError::CorruptBlock {
                    expected: target,
                    actual,
                });
            }
        }
        if len != expected_len {
            return Err(ArcError::DecodeBlock(format!(
                "map collection {target} holds {len} entries; its parent says {expected_len}"
            )));
        }
        let root = MapTree::load_from_store(inner_hash, alg, store, opts, 0)?;
        if root.count() != len {
            return Err(ArcError::DecodeBlock(format!(
                "map collection {target} tree count {} does not match root len {len}",
                root.count()
            )));
        }
        Ok(Self {
            root: Some(root),
            len,
            cold_map_root: Some(target),
            chunk_config,
        })
    }

    /// Construct a `PARC3` v2 (`MapScheme::Radix16V1`) inclusion proof for `key` under **any**
    /// commitment algorithm `alg` (routing is fixed to SHA-256).
    pub fn prove_radix16_v1_inclusion(
        &self,
        key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<KeyedMapInclusionProof<TreeHash>, ArcError> {
        self.prove_inclusion_any_alg(key, alg)
    }

    /// Construct a `PARC3` v2 (`MapScheme::Radix16V1`) absence proof for `key` under **any**
    /// commitment algorithm `alg` (routing is fixed to SHA-256).
    pub fn prove_radix16_v1_absence(
        &self,
        key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<KeyedMapAbsenceProof<TreeHash>, ArcError> {
        self.prove_absence_any_alg(key, alg)
    }

    /// Number of entries in this map.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Look up `key` in `O(log N)` steps (precomputing routing digest once).
    pub fn get(&self, key: &MapKey) -> Option<&FieldValue> {
        let mut cur = self.root.as_ref()?;
        let digest = routing_digest(key);
        let mut depth = 0usize;
        loop {
            match cur.as_ref() {
                MapTree::SingleLeaf { key: k, value, .. } => {
                    return if k == key { Some(value) } else { None };
                }
                MapTree::MultiLeaf { entries, .. } => return entries.get(key),
                MapTree::Internal { children, .. } => {
                    let nib = nibble_at(&digest, depth);
                    cur = children.get(nib)?;
                    depth += 1;
                }
                MapTree::Cold { .. } => return None,
            }
        }
    }

    /// Domain-separated SHA-256 root [`TreeHash`].
    pub fn tree_hash(&self) -> TreeHash {
        self.root_hash(&Sha256Alg::new())
            .expect("SHA-256 MerkleMap root_hash")
    }

    /// Domain-separated root [`TreeHash`] under `alg`.
    pub fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        let inner = match &self.root {
            None => None,
            Some(r) => Some(r.hash_for(alg, self.chunk_config)?),
        };
        Ok(alg.hash_collection_root(self.len, inner)?)
    }

    /// Return a new `MerkleMap` with `key -> value` inserted or updated, sharing untouched
    /// branches. A value the mode `NONE` map cannot hold is refused as in
    /// [`MerkleMap::from_entries`].
    pub fn insert(&self, key: MapKey, value: FieldValue) -> Result<Self, ArcError> {
        check_map_value(&value)?;
        let digest = routing_digest(&key);
        let (root, added) = insert_tree(self.root.as_ref(), digest, key, value, 0);
        Ok(Self {
            root: Some(root),
            len: self.len.saturating_add(usize::from(added)),
            cold_map_root: None,
            chunk_config: self.chunk_config,
        })
    }

    /// Return a new `MerkleMap` with `key` removed, sharing untouched branches.
    pub fn remove(&self, key: &MapKey) -> Self {
        let Some(ref root) = self.root else {
            return self.clone();
        };
        let digest = routing_digest(key);
        let (next, removed) = remove_tree(root, &digest, key, 0);
        Self {
            root: next,
            len: self.len.saturating_sub(usize::from(removed)),
            cold_map_root: None,
            chunk_config: self.chunk_config,
        }
    }

    /// Apply a batch of `(key, Option<FieldValue>)` edits in a single pass, precomputing each
    /// key's routing digest once and partitioning sorted slices in-place with zero intermediate
    /// `BTreeMap` allocations.
    pub fn fork_batch(&self, edits: &[(MapKey, Option<FieldValue>)]) -> Result<Self, ArcError> {
        if edits.is_empty() {
            return Ok(self.clone());
        }
        // Fast path for single-edit batch: avoids sorting/Vec overhead completely.
        if edits.len() == 1 {
            let (k, v) = &edits[0];
            return match v {
                Some(val) => self.insert(k.clone(), val.clone()),
                None => Ok(self.remove(k)),
            };
        }
        let mut prepared: Vec<([u8; 32], MapKey, Option<FieldValue>, usize)> =
            Vec::with_capacity(edits.len());
        for (seq, (k, v)) in edits.iter().enumerate() {
            if let Some(val) = v {
                check_map_value(val)?;
            }
            prepared.push((routing_digest(k), k.clone(), v.clone(), seq));
        }
        // Sort by (digest, key, seq) so identical keys are adjacent and last write wins.
        prepared.sort_unstable_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.3.cmp(&b.3))
        });
        let mut deduped: Vec<([u8; 32], MapKey, Option<FieldValue>)> =
            Vec::with_capacity(prepared.len());
        for (d, k, v, _) in prepared {
            if let Some(last) = deduped.last_mut()
                && last.0 == d
                && last.1 == k
            {
                last.2 = v;
            } else {
                deduped.push((d, k, v));
            }
        }
        let (next, delta) = batch_tree(self.root.as_ref(), &deduped, 0);
        let next_len = (self.len as isize + delta).max(0) as usize;
        Ok(Self {
            root: next,
            len: next_len,
            cold_map_root: None,
            chunk_config: self.chunk_config,
        })
    }

    /// Compare whether two underlying root nodes share the exact same `Arc` pointer.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        match (&self.root, &other.root) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// Construct a provisional inclusion proof for `key` under `alg`.
    /// Note: standalone `MerkleMap` proofs support `Sha256Alg`; for multi-algorithm `PARC3` v2
    /// proofs (SHA-256 routing + arbitrary commitment `alg`), use [`Self::prove_radix16_v1_inclusion`].
    pub fn prove_inclusion(
        &self,
        key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<KeyedMapInclusionProof<TreeHash>, ArcError> {
        if alg.algorithm_id() != AlgorithmId::SHA256 {
            return Err(ArcError::MissingAlgorithmHash {
                algorithm: alg.algorithm_id(),
            });
        }
        self.prove_inclusion_any_alg(key, alg)
    }

    fn prove_inclusion_any_alg(
        &self,
        key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<KeyedMapInclusionProof<TreeHash>, ArcError> {
        let Some(ref root) = self.root else {
            return Err(ArcError::MissingMapKey { key: key.clone() });
        };
        let inner_root = root.hash_for(alg, self.chunk_config)?;
        let digest = routing_digest(key);
        let mut cur = root.as_ref();
        let mut depth = 0usize;
        let mut steps = Vec::new();
        loop {
            match cur {
                MapTree::SingleLeaf {
                    key: ek, value: ev, ..
                } => {
                    if ek != key {
                        return Err(ArcError::MissingMapKey { key: key.clone() });
                    }
                    return Ok(KeyedMapInclusionProof {
                        key: key.clone(),
                        value: proof_value_from_field(ev, None, &self.chunk_config, alg)?,
                        sibling_entries: BTreeMap::new(),
                        steps,
                        len: self.len(),
                        inner_root,
                    });
                }
                MapTree::MultiLeaf { entries, .. } => {
                    let Some(val) = entries.get(key) else {
                        return Err(ArcError::MissingMapKey { key: key.clone() });
                    };
                    let mut sibling_entries = BTreeMap::new();
                    for (ek, ev) in entries {
                        if ek != key {
                            sibling_entries.insert(
                                ek.clone(),
                                proof_value_from_field(ev, None, &self.chunk_config, alg)?,
                            );
                        }
                    }
                    return Ok(KeyedMapInclusionProof {
                        key: key.clone(),
                        value: proof_value_from_field(val, None, &self.chunk_config, alg)?,
                        sibling_entries,
                        steps,
                        len: self.len(),
                        inner_root,
                    });
                }
                MapTree::Internal { children, .. } => {
                    let nib = nibble_at(&digest, depth);
                    let Some(next) = children.get(nib) else {
                        return Err(ArcError::MissingMapKey { key: key.clone() });
                    };
                    let sibling_slots =
                        collect_sibling_slots(children, nib, alg, self.chunk_config)?;
                    steps.push(KeyedMapStep {
                        nibble: nib,
                        sibling_slots,
                    });
                    cur = next.as_ref();
                    depth += 1;
                }
                MapTree::Cold { hash } => {
                    return Err(ArcError::ColdNode(*hash));
                }
            }
        }
    }

    /// Construct a provisional absence proof for `key` under `alg`.
    pub fn prove_absence(
        &self,
        key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<KeyedMapAbsenceProof<TreeHash>, ArcError> {
        if alg.algorithm_id() != AlgorithmId::SHA256 {
            return Err(ArcError::MissingAlgorithmHash {
                algorithm: alg.algorithm_id(),
            });
        }
        self.prove_absence_any_alg(key, alg)
    }

    fn prove_absence_any_alg(
        &self,
        key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<KeyedMapAbsenceProof<TreeHash>, ArcError> {
        let Some(ref root) = self.root else {
            return Ok(KeyedMapAbsenceProof::Empty);
        };
        let inner_root = root.hash_for(alg, self.chunk_config)?;
        let digest = routing_digest(key);
        let mut cur = root.as_ref();
        let mut depth = 0usize;
        let mut steps = Vec::new();
        loop {
            match cur {
                MapTree::SingleLeaf {
                    key: ek, value: ev, ..
                } => {
                    if ek == key {
                        return Err(ArcError::DecodeBlock(format!(
                            "cannot prove absence of present key {key:?}"
                        )));
                    }
                    let mut leaf_entries = BTreeMap::new();
                    leaf_entries.insert(
                        ek.clone(),
                        proof_value_from_field(ev, None, &self.chunk_config, alg)?,
                    );
                    return Ok(KeyedMapAbsenceProof::LeafMismatch {
                        key: key.clone(),
                        leaf_entries,
                        steps,
                        len: self.len(),
                        inner_root,
                    });
                }
                MapTree::MultiLeaf { entries, .. } => {
                    if entries.contains_key(key) {
                        return Err(ArcError::DecodeBlock(format!(
                            "cannot prove absence of present key {key:?}"
                        )));
                    }
                    let mut leaf_entries = BTreeMap::new();
                    for (ek, ev) in entries {
                        leaf_entries.insert(
                            ek.clone(),
                            proof_value_from_field(ev, None, &self.chunk_config, alg)?,
                        );
                    }
                    return Ok(KeyedMapAbsenceProof::LeafMismatch {
                        key: key.clone(),
                        leaf_entries,
                        steps,
                        len: self.len(),
                        inner_root,
                    });
                }
                MapTree::Internal { children, .. } => {
                    let nib = nibble_at(&digest, depth);
                    let sibling_slots =
                        collect_sibling_slots(children, nib, alg, self.chunk_config)?;
                    steps.push(KeyedMapStep {
                        nibble: nib,
                        sibling_slots,
                    });
                    match children.get(nib) {
                        Some(next) => {
                            cur = next.as_ref();
                            depth += 1;
                        }
                        None => {
                            return Ok(KeyedMapAbsenceProof::EmptySlot {
                                key: key.clone(),
                                steps,
                                len: self.len(),
                                inner_root,
                            });
                        }
                    }
                }
                MapTree::Cold { hash } => {
                    return Err(ArcError::ColdNode(*hash));
                }
            }
        }
    }

    /// Construct a provisional single-key update witness for setting/removing `key`.
    pub fn witness_update(
        &self,
        key: &MapKey,
        new_value: Option<&FieldValue>,
        alg: &dyn HasherAlg,
    ) -> Result<KeyedMapUpdateWitness<TreeHash>, ArcError> {
        if alg.algorithm_id() != AlgorithmId::SHA256 {
            return Err(ArcError::MissingAlgorithmHash {
                algorithm: alg.algorithm_id(),
            });
        }
        let new_pv = match new_value {
            Some(v) => Some(proof_value_from_field(v, None, &self.chunk_config, alg)?),
            None => None,
        };
        let Some(ref root) = self.root else {
            return Ok(KeyedMapUpdateWitness {
                key: key.clone(),
                old_value: None,
                new_value: new_pv,
                sibling_entries: BTreeMap::new(),
                steps: Vec::new(),
                old_len: 0,
                old_inner_root: None,
                sibling_proof: None,
            });
        };
        let old_inner = root.hash_for(alg, self.chunk_config)?;
        let digest = routing_digest(key);
        let mut cur = root.as_ref();
        let mut depth = 0usize;
        let mut steps = Vec::new();
        let mut last_internal: Option<(&CompactChildren, u8)> = None;
        loop {
            match cur {
                MapTree::SingleLeaf {
                    key: ek, value: ev, ..
                } => {
                    let (old_pv, sibling_entries) = if ek == key {
                        (
                            Some(proof_value_from_field(ev, None, &self.chunk_config, alg)?),
                            BTreeMap::new(),
                        )
                    } else {
                        let mut m = BTreeMap::new();
                        m.insert(
                            ek.clone(),
                            proof_value_from_field(ev, None, &self.chunk_config, alg)?,
                        );
                        (None, m)
                    };
                    let sibling_proof = maybe_build_sibling_proof(
                        new_value.is_none() && old_pv.is_some() && sibling_entries.is_empty(),
                        last_internal,
                        self.chunk_config,
                        alg,
                    )?;
                    return Ok(KeyedMapUpdateWitness {
                        key: key.clone(),
                        old_value: old_pv,
                        new_value: new_pv,
                        sibling_entries,
                        steps,
                        old_len: self.len(),
                        old_inner_root: Some(old_inner),
                        sibling_proof,
                    });
                }
                MapTree::MultiLeaf { entries, .. } => {
                    let old_pv = match entries.get(key) {
                        Some(v) => Some(proof_value_from_field(v, None, &self.chunk_config, alg)?),
                        None => None,
                    };
                    let mut sibling_entries = BTreeMap::new();
                    for (ek, ev) in entries {
                        if ek != key {
                            sibling_entries.insert(
                                ek.clone(),
                                proof_value_from_field(ev, None, &self.chunk_config, alg)?,
                            );
                        }
                    }
                    let sibling_proof = maybe_build_sibling_proof(
                        new_value.is_none() && old_pv.is_some() && sibling_entries.is_empty(),
                        last_internal,
                        self.chunk_config,
                        alg,
                    )?;
                    return Ok(KeyedMapUpdateWitness {
                        key: key.clone(),
                        old_value: old_pv,
                        new_value: new_pv,
                        sibling_entries,
                        steps,
                        old_len: self.len(),
                        old_inner_root: Some(old_inner),
                        sibling_proof,
                    });
                }
                MapTree::Internal { children, .. } => {
                    let nib = nibble_at(&digest, depth);
                    let sibling_slots =
                        collect_sibling_slots(children, nib, alg, self.chunk_config)?;
                    steps.push(KeyedMapStep {
                        nibble: nib,
                        sibling_slots,
                    });
                    last_internal = Some((children, nib));
                    match children.get(nib) {
                        Some(next) => {
                            cur = next.as_ref();
                            depth += 1;
                        }
                        None => {
                            return Ok(KeyedMapUpdateWitness {
                                key: key.clone(),
                                old_value: None,
                                new_value: new_pv,
                                sibling_entries: BTreeMap::new(),
                                steps,
                                old_len: self.len(),
                                old_inner_root: Some(old_inner),
                                sibling_proof: None,
                            });
                        }
                    }
                }
                MapTree::Cold { hash } => {
                    return Err(ArcError::ColdNode(*hash));
                }
            }
        }
    }
}

fn maybe_build_sibling_proof(
    needs_collapse: bool,
    last_internal: Option<(&CompactChildren, u8)>,
    chunk_config: ChunkTreeConfig,
    alg: &dyn HasherAlg,
) -> Result<Option<KeyedMapSiblingProof<TreeHash>>, ArcError> {
    if !needs_collapse {
        return Ok(None);
    }
    let Some((children, last_nib)) = last_internal else {
        return Ok(None);
    };
    if children.len() != 2 {
        return Ok(None);
    }
    let Some((_, sib_tree)) = children.iter().find(|&(n, _)| n != last_nib) else {
        return Ok(None);
    };
    Ok(Some(match sib_tree.as_ref() {
        MapTree::SingleLeaf { key, value, .. } => {
            let mut sib_map = BTreeMap::new();
            sib_map.insert(
                key.clone(),
                proof_value_from_field(value, None, &chunk_config, alg)?,
            );
            KeyedMapSiblingProof::SingleLeaf(sib_map)
        }
        MapTree::MultiLeaf {
            entries: sib_entries,
            ..
        } => {
            let mut sib_map = BTreeMap::new();
            for (sk, sv) in sib_entries {
                sib_map.insert(
                    sk.clone(),
                    proof_value_from_field(sv, None, &chunk_config, alg)?,
                );
            }
            if sib_map.len() == 1 {
                KeyedMapSiblingProof::SingleLeaf(sib_map)
            } else {
                KeyedMapSiblingProof::MultiLeaf(sib_map)
            }
        }
        MapTree::Internal {
            children: sib_children,
            ..
        } => {
            let mut slots = BTreeMap::new();
            for (nib, child) in sib_children.iter() {
                slots.insert(u32::from(nib) + 2, child.hash_for(alg, chunk_config)?);
            }
            KeyedMapSiblingProof::InternalSlots(slots)
        }
        MapTree::Cold { hash } => {
            return Err(ArcError::ColdNode(*hash));
        }
    }))
}

fn collect_sibling_slots(
    children: &CompactChildren,
    skip_nib: u8,
    alg: &dyn HasherAlg,
    chunk_config: ChunkTreeConfig,
) -> Result<BTreeMap<u32, ProofValue<TreeHash>>, ArcError> {
    let mut slots = BTreeMap::new();
    for (nib, child) in children.iter() {
        if nib != skip_nib {
            slots.insert(
                u32::from(nib) + 2,
                ProofValue::MessageDigest(child.hash_for(alg, chunk_config)?),
            );
        }
    }
    Ok(slots)
}

fn collect_tree_entries(tree: &MapTree, out: &mut BTreeMap<MapKey, FieldValue>) {
    match tree {
        MapTree::SingleLeaf { key, value, .. } => {
            out.insert(key.clone(), value.clone());
        }
        MapTree::MultiLeaf { entries, .. } => {
            for (k, v) in entries {
                out.insert(k.clone(), v.clone());
            }
        }
        MapTree::Internal { children, .. } => {
            for child in &children.slots {
                collect_tree_entries(child, out);
            }
        }
        MapTree::Cold { .. } => {}
    }
}

fn build_internal_from_children(children: CompactChildren) -> Option<Arc<MapTree>> {
    if children.len() == 0 {
        return None;
    }
    let has_cold = children
        .slots
        .iter()
        .any(|c| matches!(c.as_ref(), MapTree::Cold { .. }));
    let count: usize = children.slots.iter().map(|c| c.count()).sum();
    if children.len() == 1 && matches!(children.slots[0].as_ref(), MapTree::SingleLeaf { .. }) {
        return Some(Arc::clone(&children.slots[0]));
    }
    if !has_cold && count == 1 {
        let only = children.slots.into_vec().into_iter().next().unwrap();
        let mut all = Vec::with_capacity(1);
        collect_all_entries(&only, &mut all);
        return MapTree::from_sorted_entries(&mut all, 0);
    }
    Some(Arc::new(MapTree::Internal {
        children,
        count,
        cache: MapHashes::default(),
    }))
}

fn collect_all_entries(tree: &MapTree, out: &mut Vec<([u8; 32], MapKey, FieldValue)>) {
    match tree {
        MapTree::SingleLeaf {
            digest, key, value, ..
        } => out.push((*digest, key.clone(), value.clone())),
        MapTree::MultiLeaf { entries, .. } => {
            for (k, v) in entries {
                out.push((routing_digest(k), k.clone(), v.clone()));
            }
        }
        MapTree::Internal { children, .. } => {
            for c in children.slots.iter() {
                collect_all_entries(c, out);
            }
        }
        MapTree::Cold { .. } => {}
    }
}

fn insert_tree(
    cur: Option<&Arc<MapTree>>,
    digest: [u8; 32],
    key: MapKey,
    value: FieldValue,
    depth: usize,
) -> (Arc<MapTree>, bool) {
    match cur.map(Arc::as_ref) {
        None => (
            Arc::new(MapTree::SingleLeaf {
                digest,
                key,
                value,
                cache: MapHashes::default(),
            }),
            true,
        ),
        Some(MapTree::SingleLeaf {
            digest: d0,
            key: k0,
            value: v0,
            ..
        }) => {
            if k0 == &key {
                return (
                    Arc::new(MapTree::SingleLeaf {
                        digest,
                        key,
                        value,
                        cache: MapHashes::default(),
                    }),
                    false,
                );
            }
            let mut two = vec![(*d0, k0.clone(), v0.clone()), (digest, key, value)];
            two.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            (
                MapTree::from_sorted_entries(&mut two, depth).expect("non-empty"),
                true,
            )
        }
        Some(MapTree::MultiLeaf { entries, .. }) => {
            let mut next = entries.clone();
            let added = next.insert(key, value).is_none();
            (
                Arc::new(MapTree::MultiLeaf {
                    entries: next,
                    cache: MapHashes::default(),
                }),
                added,
            )
        }
        Some(MapTree::Internal { children, .. }) => {
            let nib = nibble_at(&digest, depth);
            let (updated_child, added) =
                insert_tree(children.get(nib), digest, key, value, depth + 1);
            let next_children = children.with_set(nib, updated_child);
            (
                build_internal_from_children(next_children).expect("non-empty"),
                added,
            )
        }
        Some(MapTree::Cold { .. }) => {
            // Caller should hydrate the key path via `hydrate_key_path` before mutating.
            (
                Arc::new(MapTree::SingleLeaf {
                    digest,
                    key,
                    value,
                    cache: MapHashes::default(),
                }),
                false,
            )
        }
    }
}

fn remove_tree(
    cur: &Arc<MapTree>,
    digest: &[u8; 32],
    key: &MapKey,
    depth: usize,
) -> (Option<Arc<MapTree>>, bool) {
    match cur.as_ref() {
        MapTree::SingleLeaf { key: k0, .. } => {
            if k0 == key {
                (None, true)
            } else {
                (Some(Arc::clone(cur)), false)
            }
        }
        MapTree::MultiLeaf { entries, .. } => {
            if !entries.contains_key(key) {
                return (Some(Arc::clone(cur)), false);
            }
            let mut next = entries.clone();
            next.remove(key);
            if next.is_empty() {
                (None, true)
            } else if next.len() == 1 {
                let (k, v) = next.into_iter().next().unwrap();
                (
                    Some(Arc::new(MapTree::SingleLeaf {
                        digest: routing_digest(&k),
                        key: k,
                        value: v,
                        cache: MapHashes::default(),
                    })),
                    true,
                )
            } else {
                (
                    Some(Arc::new(MapTree::MultiLeaf {
                        entries: next,
                        cache: MapHashes::default(),
                    })),
                    true,
                )
            }
        }
        MapTree::Internal { children, .. } => {
            let nib = nibble_at(digest, depth);
            let Some(child) = children.get(nib) else {
                return (Some(Arc::clone(cur)), false);
            };
            let (next_child, removed) = remove_tree(child, digest, key, depth + 1);
            let next_children = match next_child {
                Some(updated) => children.with_set(nib, updated),
                None => children.with_removed(nib),
            };
            (build_internal_from_children(next_children), removed)
        }
        MapTree::Cold { .. } => (Some(Arc::clone(cur)), false),
    }
}

/// Apply a pre-sorted, deduplicated slice of `([u8; 32], MapKey, Option<FieldValue>)` edits
/// with zero intermediate `BTreeMap` allocations!
fn batch_tree(
    cur: Option<&Arc<MapTree>>,
    edits: &[([u8; 32], MapKey, Option<FieldValue>)],
    depth: usize,
) -> (Option<Arc<MapTree>>, isize) {
    if edits.is_empty() {
        return (cur.cloned(), 0);
    }
    match cur.map(Arc::as_ref) {
        None => {
            let mut entries: Vec<([u8; 32], MapKey, FieldValue)> = edits
                .iter()
                .filter_map(|(d, k, v)| v.as_ref().map(|val| (*d, k.clone(), val.clone())))
                .collect();
            let added = entries.len() as isize;
            (MapTree::from_sorted_entries(&mut entries, depth), added)
        }
        Some(MapTree::SingleLeaf {
            digest: d0,
            key: k0,
            value: v0,
            ..
        }) => {
            let mut entries: Vec<([u8; 32], MapKey, FieldValue)> =
                Vec::with_capacity(edits.len() + 1);
            let mut kept_old = true;
            for (d, k, v) in edits {
                if k == k0 {
                    kept_old = false;
                }
                if let Some(val) = v {
                    entries.push((*d, k.clone(), val.clone()));
                }
            }
            if kept_old {
                entries.push((*d0, k0.clone(), v0.clone()));
            }
            let delta = (entries.len() as isize) - 1;
            entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            (MapTree::from_sorted_entries(&mut entries, depth), delta)
        }
        Some(MapTree::MultiLeaf { entries, .. }) => {
            let old_len = entries.len() as isize;
            let mut next = entries.clone();
            for (_, k, v) in edits {
                match v {
                    Some(val) => {
                        next.insert(k.clone(), val.clone());
                    }
                    None => {
                        next.remove(k);
                    }
                }
            }
            let delta = (next.len() as isize) - old_len;
            if next.is_empty() {
                (None, delta)
            } else if next.len() == 1 {
                let (k, v) = next.into_iter().next().unwrap();
                (
                    Some(Arc::new(MapTree::SingleLeaf {
                        digest: routing_digest(&k),
                        key: k,
                        value: v,
                        cache: MapHashes::default(),
                    })),
                    delta,
                )
            } else {
                (
                    Some(Arc::new(MapTree::MultiLeaf {
                        entries: next,
                        cache: MapHashes::default(),
                    })),
                    delta,
                )
            }
        }
        Some(MapTree::Internal { children, .. }) => {
            let mut next_bitmap = 0u16;
            let mut next_slots: Vec<Arc<MapTree>> = Vec::with_capacity(children.len() + 4);
            let mut e_idx = 0usize;
            let mut c_bm = children.bitmap;
            let mut c_idx = 0usize;
            let mut total_delta: isize = 0;

            while c_bm != 0 || e_idx < edits.len() {
                let c_nib = if c_bm != 0 {
                    c_bm.trailing_zeros() as u8
                } else {
                    16
                };
                let e_nib = if e_idx < edits.len() {
                    nibble_at(&edits[e_idx].0, depth)
                } else {
                    16
                };
                if c_nib < e_nib {
                    next_bitmap |= 1u16 << c_nib;
                    next_slots.push(Arc::clone(&children.slots[c_idx]));
                    c_bm &= c_bm - 1;
                    c_idx += 1;
                } else {
                    let nib = e_nib;
                    let mut e_end = e_idx + 1;
                    while e_end < edits.len() && nibble_at(&edits[e_end].0, depth) == nib {
                        e_end += 1;
                    }
                    let existing = if c_nib == nib {
                        let ch = &children.slots[c_idx];
                        c_bm &= c_bm - 1;
                        c_idx += 1;
                        Some(ch)
                    } else {
                        None
                    };
                    let (updated_opt, d) = batch_tree(existing, &edits[e_idx..e_end], depth + 1);
                    total_delta += d;
                    if let Some(updated) = updated_opt {
                        next_bitmap |= 1u16 << nib;
                        next_slots.push(updated);
                    }
                    e_idx = e_end;
                }
            }
            (
                build_internal_from_children(CompactChildren {
                    bitmap: next_bitmap,
                    slots: next_slots.into_boxed_slice(),
                }),
                total_delta,
            )
        }
        Some(MapTree::Cold { .. }) => (cur.cloned(), 0),
    }
}
