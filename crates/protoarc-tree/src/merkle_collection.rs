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
// NOTE: Per `quneiform/protoarc#3`, the keyed map structure remains explicitly open / unsettled.
// All internal nodes are private (`MapTree`) and built from `NodeKind::Bucket` `ProtoNode`s so
// untouched branches share `Arc<ProtoNode>` pointers across `insert`/`remove`/`fork_batch` and
// roots remain deterministic regardless of insertion/deletion history.

#[derive(Debug, Clone)]
enum MapTree {
    Leaf {
        node: Arc<ProtoNode>,
        entries: BTreeMap<MapKey, FieldValue>,
    },
    Internal {
        node: Arc<ProtoNode>,
        children: BTreeMap<u8, Arc<MapTree>>,
        count: usize,
    },
}

impl MapTree {
    fn proto_node(&self) -> &Arc<ProtoNode> {
        match self {
            Self::Leaf { node, .. } | Self::Internal { node, .. } => node,
        }
    }

    fn count(&self) -> usize {
        match self {
            Self::Leaf { entries, .. } => entries.len(),
            Self::Internal { count, .. } => *count,
        }
    }

    fn from_entries(
        entries: BTreeMap<MapKey, FieldValue>,
        depth: usize,
        chunk_config: ChunkTreeConfig,
    ) -> Option<Arc<Self>> {
        if entries.is_empty() {
            return None;
        }
        if entries.len() == 1 || depth >= 64 {
            let mut fields = BTreeMap::new();
            fields.insert(1u32, FieldValue::map(entries.clone()));
            let node = Arc::new(
                ProtoNode::with_chunk_config(
                    NodeKind::Bucket,
                    RedactionMode::None,
                    fields,
                    Vec::new(),
                    chunk_config,
                )
                .expect("valid chunk config"),
            );
            return Some(Arc::new(Self::Leaf { node, entries }));
        }
        let mut buckets: BTreeMap<u8, BTreeMap<MapKey, FieldValue>> = BTreeMap::new();
        for (k, v) in entries {
            let nib = key_nibble(&k, depth);
            buckets.entry(nib).or_default().insert(k, v);
        }
        let mut children = BTreeMap::new();
        let mut fields = BTreeMap::new();
        let mut count = 0usize;
        for (nib, sub) in buckets {
            if let Some(child) = Self::from_entries(sub, depth + 1, chunk_config) {
                count += child.count();
                fields.insert(
                    u32::from(nib) + 2,
                    FieldValue::Message(NodeRef::Hot(Arc::clone(child.proto_node()))),
                );
                children.insert(nib, child);
            }
        }
        let node = Arc::new(
            ProtoNode::with_chunk_config(
                NodeKind::Bucket,
                RedactionMode::None,
                fields,
                Vec::new(),
                chunk_config,
            )
            .expect("valid chunk config"),
        );
        Some(Arc::new(Self::Internal {
            node,
            children,
            count,
        }))
    }
}

/// Refuse a value the mode `NONE` buckets of a `MerkleMap` cannot hold (each leaf bucket
/// keeps its entries in field 1).
fn check_map_value(value: &FieldValue) -> Result<(), ArcError> {
    check_value_mode(RedactionMode::None, 1, value)
}

fn key_nibble(key: &MapKey, depth: usize) -> u8 {
    let digest = keyed_map_radix::<protoarc_rule::Sha256Hasher>(key);
    let b = digest[depth / 2];
    if depth.is_multiple_of(2) {
        b >> 4
    } else {
        b & 0x0f
    }
}

/// Persistent, structurally shared keyed Merkle map with private internal topology.
///
/// The internal map representation is encapsulated and unsettled per `quneiform/protoarc#3`.
#[derive(Debug, Clone)]
pub struct MerkleMap {
    root: Option<Arc<MapTree>>,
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
            chunk_config: provisional_chunk_config(),
        }
    }

    /// Construct a `MerkleMap` from an iterator of `(MapKey, FieldValue)` pairs. The map is
    /// mode `NONE` (SPEC §4.2): a value holding a hot message of another mode is refused with
    /// [`ArcError::RedactionModeMismatch`], and a stub `NONE` cannot commit with
    /// [`ArcError::StubRefused`].
    pub fn from_entries(
        entries: impl IntoIterator<Item = (MapKey, FieldValue)>,
    ) -> Result<Self, ArcError> {
        let map: BTreeMap<MapKey, FieldValue> = entries.into_iter().collect();
        map.values().try_for_each(check_map_value)?;
        let chunk_config = provisional_chunk_config();
        let root = MapTree::from_entries(map, 0, chunk_config);
        Ok(Self { root, chunk_config })
    }

    /// Number of entries in this map.
    pub fn len(&self) -> usize {
        self.root.as_ref().map_or(0, |r| r.count())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Look up `key` in `O(log N)` steps.
    pub fn get(&self, key: &MapKey) -> Option<&FieldValue> {
        let mut cur = self.root.as_ref()?;
        let mut depth = 0usize;
        loop {
            match cur.as_ref() {
                MapTree::Leaf { entries, .. } => return entries.get(key),
                MapTree::Internal { children, .. } => {
                    let nib = key_nibble(key, depth);
                    cur = children.get(&nib)?;
                    depth += 1;
                }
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
            Some(r) => Some(r.proto_node().hash_for(alg)?),
        };
        Ok(alg.hash_collection_root(self.len(), inner)?)
    }

    /// Return a new `MerkleMap` with `key -> value` inserted or updated, sharing untouched
    /// branches. A value the mode `NONE` map cannot hold is refused as in
    /// [`MerkleMap::from_entries`].
    pub fn insert(&self, key: MapKey, value: FieldValue) -> Result<Self, ArcError> {
        check_map_value(&value)?;
        let root = insert_tree(self.root.as_deref(), key, value, 0, self.chunk_config);
        Ok(Self {
            root: Some(root),
            chunk_config: self.chunk_config,
        })
    }

    /// Return a new `MerkleMap` with `key` removed, sharing untouched branches.
    pub fn remove(&self, key: &MapKey) -> Self {
        let Some(ref root) = self.root else {
            return self.clone();
        };
        let next = remove_tree(root, key, 0, self.chunk_config);
        Self {
            root: next,
            chunk_config: self.chunk_config,
        }
    }

    /// Apply a batch of `(key, Option<FieldValue>)` edits in a single pass, rebuilding each
    /// touched internal node once.
    pub fn fork_batch(&self, edits: &[(MapKey, Option<FieldValue>)]) -> Result<Self, ArcError> {
        if edits.is_empty() {
            return Ok(self.clone());
        }
        let mut grouped: BTreeMap<MapKey, Option<FieldValue>> = BTreeMap::new();
        for (k, v) in edits {
            if let Some(v) = v {
                check_map_value(v)?;
            }
            grouped.insert(k.clone(), v.clone());
        }
        let next = batch_tree(self.root.as_deref(), grouped, 0, self.chunk_config);
        Ok(Self {
            root: next,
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
    /// Note: currently supports `Sha256Alg` (since internal radix nibbles derive from SHA-256).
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
        let Some(ref root) = self.root else {
            return Err(ArcError::MissingMapKey { key: key.clone() });
        };
        let inner_root = root.proto_node().hash_for(alg)?;
        let mut cur = root.as_ref();
        let mut depth = 0usize;
        let mut steps = Vec::new();
        loop {
            match cur {
                MapTree::Leaf { entries, .. } => {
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
                    let nib = key_nibble(key, depth);
                    let Some(next) = children.get(&nib) else {
                        return Err(ArcError::MissingMapKey { key: key.clone() });
                    };
                    let sibling_slots = collect_sibling_slots(children, nib, alg)?;
                    steps.push(KeyedMapStep {
                        nibble: nib,
                        sibling_slots,
                    });
                    cur = next.as_ref();
                    depth += 1;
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
        let Some(ref root) = self.root else {
            return Ok(KeyedMapAbsenceProof::Empty);
        };
        let inner_root = root.proto_node().hash_for(alg)?;
        let mut cur = root.as_ref();
        let mut depth = 0usize;
        let mut steps = Vec::new();
        loop {
            match cur {
                MapTree::Leaf { entries, .. } => {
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
                    let nib = key_nibble(key, depth);
                    let sibling_slots = collect_sibling_slots(children, nib, alg)?;
                    steps.push(KeyedMapStep {
                        nibble: nib,
                        sibling_slots,
                    });
                    match children.get(&nib) {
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
        let old_inner = root.proto_node().hash_for(alg)?;
        let mut cur = root.as_ref();
        let mut depth = 0usize;
        let mut steps = Vec::new();
        let mut last_internal: Option<(&BTreeMap<u8, Arc<MapTree>>, u8)> = None;
        loop {
            match cur {
                MapTree::Leaf { entries, .. } => {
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
                    let mut sibling_proof = None;
                    if new_value.is_none()
                        && old_pv.is_some()
                        && sibling_entries.is_empty()
                        && let Some((children, last_nib)) = last_internal
                        && children.len() == 2
                        && let Some((_, sib_tree)) = children.iter().find(|&(&n, _)| n != last_nib)
                    {
                        sibling_proof = Some(match sib_tree.as_ref() {
                            MapTree::Leaf {
                                entries: sib_entries,
                                ..
                            } => {
                                let mut sib_map = BTreeMap::new();
                                for (sk, sv) in sib_entries {
                                    sib_map.insert(
                                        sk.clone(),
                                        proof_value_from_field(sv, None, &self.chunk_config, alg)?,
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
                                for (&nib, child) in sib_children {
                                    slots.insert(
                                        u32::from(nib) + 2,
                                        child.proto_node().hash_for(alg)?,
                                    );
                                }
                                KeyedMapSiblingProof::InternalSlots(slots)
                            }
                        });
                    }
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
                    let nib = key_nibble(key, depth);
                    let sibling_slots = collect_sibling_slots(children, nib, alg)?;
                    steps.push(KeyedMapStep {
                        nibble: nib,
                        sibling_slots,
                    });
                    last_internal = Some((children, nib));
                    match children.get(&nib) {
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
            }
        }
    }
}

fn collect_sibling_slots(
    children: &BTreeMap<u8, Arc<MapTree>>,
    skip_nib: u8,
    alg: &dyn HasherAlg,
) -> Result<BTreeMap<u32, ProofValue<TreeHash>>, ArcError> {
    let mut slots = BTreeMap::new();
    for (&nib, child) in children {
        if nib != skip_nib {
            slots.insert(
                u32::from(nib) + 2,
                ProofValue::MessageDigest(child.proto_node().hash_for(alg)?),
            );
        }
    }
    Ok(slots)
}

fn build_internal_from_children(
    children: BTreeMap<u8, Arc<MapTree>>,
    chunk_config: ChunkTreeConfig,
) -> Option<Arc<MapTree>> {
    if children.is_empty() {
        return None;
    }
    let count: usize = children.values().map(|c| c.count()).sum();
    if count <= 1 {
        // Collapse single-entry subtree back to canonical Leaf.
        let mut all = BTreeMap::new();
        for c in children.values() {
            collect_all_entries(c, &mut all);
        }
        return MapTree::from_entries(all, 0, chunk_config);
    }
    let mut fields = BTreeMap::new();
    for (&nib, child) in &children {
        fields.insert(
            u32::from(nib) + 2,
            FieldValue::Message(NodeRef::Hot(Arc::clone(child.proto_node()))),
        );
    }
    let node = Arc::new(
        ProtoNode::with_chunk_config(
            NodeKind::Bucket,
            RedactionMode::None,
            fields,
            Vec::new(),
            chunk_config,
        )
        .expect("valid chunk config"),
    );
    Some(Arc::new(MapTree::Internal {
        node,
        children,
        count,
    }))
}

fn collect_all_entries(tree: &MapTree, out: &mut BTreeMap<MapKey, FieldValue>) {
    match tree {
        MapTree::Leaf { entries, .. } => {
            for (k, v) in entries {
                out.insert(k.clone(), v.clone());
            }
        }
        MapTree::Internal { children, .. } => {
            for c in children.values() {
                collect_all_entries(c, out);
            }
        }
    }
}

fn insert_tree(
    cur: Option<&MapTree>,
    key: MapKey,
    value: FieldValue,
    depth: usize,
    chunk_config: ChunkTreeConfig,
) -> Arc<MapTree> {
    match cur {
        None => {
            let mut entries = BTreeMap::new();
            entries.insert(key, value);
            MapTree::from_entries(entries, depth, chunk_config).expect("non-empty")
        }
        Some(MapTree::Leaf { entries, .. }) => {
            let mut next = entries.clone();
            next.insert(key, value);
            MapTree::from_entries(next, depth, chunk_config).expect("non-empty")
        }
        Some(MapTree::Internal { children, .. }) => {
            let nib = key_nibble(&key, depth);
            let mut next_children = children.clone();
            let updated_child = insert_tree(
                children.get(&nib).map(Arc::as_ref),
                key,
                value,
                depth + 1,
                chunk_config,
            );
            next_children.insert(nib, updated_child);
            build_internal_from_children(next_children, chunk_config).expect("non-empty")
        }
    }
}

fn remove_tree(
    cur: &MapTree,
    key: &MapKey,
    depth: usize,
    chunk_config: ChunkTreeConfig,
) -> Option<Arc<MapTree>> {
    match cur {
        MapTree::Leaf { entries, .. } => {
            if !entries.contains_key(key) {
                return Some(Arc::new(cur.clone()));
            }
            let mut next = entries.clone();
            next.remove(key);
            MapTree::from_entries(next, depth, chunk_config)
        }
        MapTree::Internal { children, .. } => {
            let nib = key_nibble(key, depth);
            let Some(child) = children.get(&nib) else {
                return Some(Arc::new(cur.clone()));
            };
            let mut next_children = children.clone();
            match remove_tree(child, key, depth + 1, chunk_config) {
                Some(updated) => {
                    next_children.insert(nib, updated);
                }
                None => {
                    next_children.remove(&nib);
                }
            }
            build_internal_from_children(next_children, chunk_config)
        }
    }
}

fn batch_tree(
    cur: Option<&MapTree>,
    edits: BTreeMap<MapKey, Option<FieldValue>>,
    depth: usize,
    chunk_config: ChunkTreeConfig,
) -> Option<Arc<MapTree>> {
    if edits.is_empty() {
        return cur.map(|c| Arc::new(c.clone()));
    }
    match cur {
        None => {
            let mut entries = BTreeMap::new();
            for (k, v) in edits {
                if let Some(val) = v {
                    entries.insert(k, val);
                }
            }
            MapTree::from_entries(entries, depth, chunk_config)
        }
        Some(MapTree::Leaf { entries, .. }) => {
            let mut next = entries.clone();
            for (k, v) in edits {
                match v {
                    Some(val) => {
                        next.insert(k, val);
                    }
                    None => {
                        next.remove(&k);
                    }
                }
            }
            MapTree::from_entries(next, depth, chunk_config)
        }
        Some(MapTree::Internal { children, .. }) => {
            let mut by_nib: BTreeMap<u8, BTreeMap<MapKey, Option<FieldValue>>> = BTreeMap::new();
            for (k, v) in edits {
                let nib = key_nibble(&k, depth);
                by_nib.entry(nib).or_default().insert(k, v);
            }
            let mut next_children = children.clone();
            for (nib, sub_edits) in by_nib {
                match batch_tree(
                    children.get(&nib).map(Arc::as_ref),
                    sub_edits,
                    depth + 1,
                    chunk_config,
                ) {
                    Some(updated) => {
                        next_children.insert(nib, updated);
                    }
                    None => {
                        next_children.remove(&nib);
                    }
                }
            }
            build_internal_from_children(next_children, chunk_config)
        }
    }
}
