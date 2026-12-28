// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use crate::chunk::{
    ChunkTreeConfig, TAG_BYTES_ROOT, TAG_STRING_ROOT, hash_chunk_leaf_generic,
    hash_chunk_node_generic, hash_chunk_root_generic, hash_collection_root_with, hash_inline_leaf,
    hash_map_radix16_root_with,
};
use crate::codec::{
    hash_list_chunk_generic, hash_list_node_generic, hash_list_root_generic, hash_node,
    ph_element_digest_generic, ph_map_digest_generic, ph_map_entry_digest_generic, validate_digest,
    write_map_key,
};
use crate::collection::{COLLECTION_ARITY, CollectionShape, LeafKind};
use crate::error::RuleError;
#[cfg(feature = "blake3")]
use crate::hasher::Blake3Hasher;
#[cfg(feature = "keccak256")]
use crate::hasher::Keccak256Hasher;
use crate::hasher::{HasherSink, RuleHasher, Sha256Hasher};
use crate::types::{
    AlgorithmId, ByteRange, FieldKindTag, FieldPath, MapKey, NodeKind, PathStep, RedactionMode,
    Scalar, Subscript, TreeHash, UnknownField,
};
use crate::view::{
    FieldVisitor, MapEntryVisitor, MapView, NodeView, RepeatedView, UnknownVisitor, ValueVisitor,
};

/// Domain tag for deterministic keyed-map radix key derivation (internal; structure unsettled).
const TAG_MAP_KEY: &[u8] = b"protoarc:v3:mapkey";

/// Compact value representation inside a [`FieldProof`] or [`UpdateWitness`].
///
/// `Message` siblings collapse to their digest. Any other value can be a [`ProofValue::Stub`]:
/// its kind and value digest. Under mode `NONE` that is only possible for large
/// `bytes`/`string` values (`> inline_bytes_threshold`), whose payload is already their
/// chunk-tree digest; under mode `PLAIN_HASH` every sibling is a stub, so a proof carries no
/// sibling's plaintext. Digests are unsalted.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ProofValue<D = TreeHash> {
    Scalar(Scalar),
    BytesInline(Vec<u8>),
    StringInline(String),
    MessageDigest(D),
    /// A hidden value: its kind and value digest. Replaces format v3's
    /// `BytesDigest` and `StringDigest`, which are `Stub { kind: BytesTree | StringTree, .. }`.
    Stub {
        kind: FieldKindTag,
        digest: D,
    },
    Repeated(Vec<ProofValue<D>>),
    Map(BTreeMap<MapKey, ProofValue<D>>),
    /// A list above the inline threshold, by its length and list collection root (format
    /// v3): what its parent body commits, so a sibling list costs one digest.
    Collection {
        len: usize,
        digest: D,
    },
    /// A promoted `PARC3` v2 `MapScheme::Radix16V1` map above `MAP_COLLECTION_THRESHOLD`,
    /// committed as `FieldKindTag::MapCollection (0x12) || varint(len) || digest[32]`.
    MapCollection {
        len: usize,
        digest: D,
    },
}

impl<D> ProofValue<D> {
    pub fn is_empty_collection(&self) -> bool {
        match self {
            Self::Repeated(items) => items.is_empty(),
            Self::Map(entries) => entries.is_empty(),
            _ => false,
        }
    }
}

/// The sibling digests of one node level on the path from a list collection leaf to its
/// inner root: the digests before and after the path's own position in its group of four.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CollectionLevel<D = TreeHash> {
    pub left: Vec<D>,
    pub right: Vec<D>,
}

impl<D> CollectionLevel<D> {
    /// Sibling digests at this level (at most three).
    pub fn len(&self) -> usize {
        self.left.len() + self.right.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The path from one element of a list collection to the collection root (format v3).
///
/// For message leaves the element's own digest is the leaf, so `chunk_before` and
/// `chunk_after` are empty and no other element's value is carried. For value chunks they
/// hold the other elements of the element's chunk. `levels` holds one entry per node level,
/// leaves first, so a proof carries at most `3 × height` sibling digests.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CollectionPath<D = TreeHash> {
    pub kind: LeafKind,
    pub len: usize,
    pub chunk_before: Vec<ProofValue<D>>,
    pub chunk_after: Vec<ProofValue<D>>,
    pub levels: Vec<CollectionLevel<D>>,
}

impl<D> CollectionPath<D> {
    /// Sibling digests across every level.
    pub fn sibling_digests(&self) -> usize {
        self.levels.iter().map(CollectionLevel::len).sum()
    }
}

/// Inclusion path for a single key inside a promoted `PARC3` v2 `MapScheme::Radix16V1`
/// map field (`FieldKindTag::MapCollection`).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct KeyedMapPath<D = TreeHash> {
    pub len: usize,
    pub sibling_entries: BTreeMap<MapKey, ProofValue<D>>,
    pub steps: Vec<KeyedMapStep<D>>,
}

/// Sibling elements within a `Repeated` or `Map` field at a single proof step.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CollectionSiblings<D = TreeHash> {
    None,
    Repeated {
        prefix: Vec<ProofValue<D>>,
        suffix: Vec<ProofValue<D>>,
    },
    Map {
        entries: BTreeMap<MapKey, ProofValue<D>>,
    },
    /// An element of a list collection (a list above the inline threshold, format v3).
    Collection(CollectionPath<D>),
    /// An entry of a map under mode `PLAIN_HASH`: the entry digests before and after the
    /// proven entry, in key order. Neither the other keys nor their values are carried, so
    /// the proof shows the entry is in the committed map, not that its key appears once.
    /// The hasher refuses a map body whose keys are not strictly ascending, but a root
    /// hashed by hand is not checked, so key uniqueness rests on whoever built the root
    /// (SPEC §4.4).
    MapEntries {
        before: Vec<D>,
        after: Vec<D>,
    },
    /// An entry of a promoted `PARC3` v2 `MapScheme::Radix16V1` map collection
    /// (`FieldKindTag::MapCollection`), verified with SHA-256 routing and the enclosing
    /// commitment hasher.
    MapCollection(KeyedMapPath<D>),
}

/// Sibling digests at one level of a `bytes` / `string` chunk-tree byte-range proof.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ChunkLevelSiblings<D = TreeHash> {
    pub left: Vec<D>,
    pub right: Vec<D>,
}

/// Self-contained Merkle proof for a contiguous [`ByteRange`] inside a committed `bytes`
/// or `string` value (either inline when `<= inline_bytes_threshold`, or chunk-tree backed).
///
/// For chunk-tree values, `opened` records the exact chunk-aligned byte interval `[c0, c1)`
/// covered by `chunks` (honestly reporting any sub-chunk prefix/suffix revealed alongside
/// `requested`), and `levels` carries only the `left`/`right` sibling digests needed to
/// recompute the chunk-tree root without disclosing untouched chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ByteRangeProof<D = TreeHash> {
    pub is_string: bool,
    pub total_len: u64,
    pub requested: ByteRange,
    pub opened: ByteRange,
    pub inline: bool,
    pub chunks: Vec<Vec<u8>>,
    pub levels: Vec<ChunkLevelSiblings<D>>,
}

impl<D> ByteRangeProof<D> {
    /// Extract the exact bytes corresponding to `self.requested` (resolved against
    /// `self.total_len`) from the opened chunks.
    pub fn extract_bytes(&self) -> Result<Vec<u8>, RuleError> {
        let total =
            usize::try_from(self.total_len).map_err(|_| RuleError::InvalidCollectionShape)?;
        let req = self.requested.resolve(total);
        if req.is_empty() {
            return Ok(Vec::new());
        }
        let open_start =
            usize::try_from(self.opened.start).map_err(|_| RuleError::InvalidCollectionShape)?;
        let open_end = self
            .opened
            .end
            .and_then(|e| usize::try_from(e).ok())
            .ok_or(RuleError::InvalidCollectionShape)?;
        if req.start < open_start || req.end > open_end {
            return Err(RuleError::InvalidCollectionShape);
        }
        let mut out = Vec::with_capacity(req.end - req.start);
        let mut cursor = open_start;
        for chunk in &self.chunks {
            let chunk_end = cursor
                .checked_add(chunk.len())
                .ok_or(RuleError::InvalidCollectionShape)?;
            let lo = req.start.max(cursor);
            let hi = req.end.min(chunk_end);
            if lo < hi {
                out.extend_from_slice(&chunk[(lo - cursor)..(hi - cursor)]);
            }
            cursor = chunk_end;
        }
        if cursor != open_end || out.len() != req.end - req.start {
            return Err(RuleError::InvalidCollectionShape);
        }
        Ok(out)
    }
}

/// Composed inclusion proof from a top-level `ProtoArc` root (across messages, lists, and
/// `Radix16V1` maps) down to a specific [`ByteRange`] inside a `bytes` or `string` value.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FieldByteRangeProof<D = TreeHash> {
    pub field_proof: FieldProof<D>,
    pub range_proof: ByteRangeProof<D>,
}

/// Self-contained `#![no_std]` update witness for a same-length byte overwrite inside a
/// committed `bytes` or `string` field (either inline or chunk-tree backed).
///
/// Authenticates `old_root` via `proof`, verifies that
/// `[overwrite_start .. overwrite_start + new_bytes.len())` lies within
/// `proof.range_proof.opened` (and preserves UTF-8 when `is_string`), and recomputes the
/// post-write root in `O(|opened_chunks| + log N)` hashes without disclosing untouched chunks.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FieldByteRangeUpdateWitness<D = TreeHash> {
    pub proof: FieldByteRangeProof<D>,
    pub overwrite_start: u64,
    pub new_bytes: Vec<u8>,
}

/// One level of a Merkle field-inclusion proof, corresponding to one node along `FieldPath`.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProofStep<D = TreeHash> {
    pub kind: NodeKind,
    pub step: PathStep,
    pub sibling_fields: BTreeMap<u32, ProofValue<D>>,
    pub collection_siblings: CollectionSiblings<D>,
    pub unknown: Vec<UnknownField>,
}

/// Self-contained Merkle inclusion proof for a single field value at `path`.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FieldProof<D = TreeHash> {
    pub path: FieldPath,
    pub value: ProofValue<D>,
    pub steps: Vec<ProofStep<D>>,
}

/// Self-contained Merkle inclusion proof for a field inside a `MerkleCollection`.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CollectionProof<D = TreeHash> {
    pub len: usize,
    pub root_hash: D,
    pub proof: FieldProof<D>,
}

/// Absence proof for a key in a protobuf `map<K, V>` field inside a message.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MapFieldAbsenceProof<D = TreeHash> {
    /// The map field itself is absent from its parent message.
    FieldAbsent {
        /// Path from the root to the parent message containing `field_number` (empty if root).
        parent_path: FieldPath,
        field_number: u32,
        sibling_fields: BTreeMap<u32, ProofValue<D>>,
        unknown: Vec<UnknownField>,
        parent_steps: Vec<ProofStep<D>>,
    },
    /// The map field is present, and its complete entry map does not contain `target_key`.
    EntryAbsent {
        path_to_map: FieldPath,
        target_key: MapKey,
        entries: BTreeMap<MapKey, ProofValue<D>>,
        steps: Vec<ProofStep<D>>,
    },
    /// The map field is present as a promoted `PARC3` v2 `Radix16V1` `MapCollection`, and
    /// `proof` proves `target_key`'s absence inside its radix trie.
    MapCollectionAbsent {
        path_to_map: FieldPath,
        proof: KeyedMapAbsenceProof<D>,
        steps: Vec<ProofStep<D>>,
    },
}

/// Provisional step inside a keyed Merkle map proof (layout unsettled per `#3`).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct KeyedMapStep<D = TreeHash> {
    pub nibble: u8,
    pub sibling_slots: BTreeMap<u32, ProofValue<D>>,
}

/// Provisional inclusion proof for a key in an encapsulated `MerkleMap` (layout unsettled per `#3`).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct KeyedMapInclusionProof<D = TreeHash> {
    pub key: MapKey,
    pub value: ProofValue<D>,
    pub sibling_entries: BTreeMap<MapKey, ProofValue<D>>,
    pub steps: Vec<KeyedMapStep<D>>,
    pub len: usize,
    pub inner_root: D,
}

/// Provisional absence proof for a key in an encapsulated `MerkleMap` (layout unsettled per `#3`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum KeyedMapAbsenceProof<D = TreeHash> {
    Empty,
    EmptySlot {
        key: MapKey,
        steps: Vec<KeyedMapStep<D>>,
        len: usize,
        inner_root: D,
    },
    LeafMismatch {
        key: MapKey,
        leaf_entries: BTreeMap<MapKey, ProofValue<D>>,
        steps: Vec<KeyedMapStep<D>>,
        len: usize,
        inner_root: D,
    },
}

/// Single-path edit operation inside an [`UpdateWitness`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum WitnessOp<D = TreeHash> {
    /// Set a field, map entry, or repeated element; `old` is `Some` if previously present or `None` if absent.
    Set {
        old: Option<ProofValue<D>>,
        new: ProofValue<D>,
    },
    /// Insert into an absent field, absent map key, or repeated index `0..=len`.
    Insert { new: ProofValue<D> },
    /// Remove an existing field, map key, or repeated element at `index`.
    Remove { old: ProofValue<D> },
}

/// Single-path update witness (wire layout unsettled per `#3`).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UpdateWitness<D = TreeHash> {
    pub path: FieldPath,
    pub op: WitnessOp<D>,
    pub steps: Vec<ProofStep<D>>,
}

/// Element-level edit inside a batched [`WitnessFieldEdit::Repeated`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum WitnessElementEdit<D = TreeHash> {
    Replace {
        index: usize,
        old: ProofValue<D>,
        new: ProofValue<D>,
    },
    Descend {
        index: usize,
        node: WitnessNode<D>,
    },
    Remove {
        index: usize,
        old: ProofValue<D>,
    },
    InsertAfter {
        after_index: Option<usize>,
        new: ProofValue<D>,
    },
}

/// Map-entry-level edit inside a batched [`WitnessFieldEdit::Map`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum WitnessMapEdit<D = TreeHash> {
    Insert {
        new: ProofValue<D>,
    },
    Replace {
        old: ProofValue<D>,
        new: ProofValue<D>,
    },
    Descend(WitnessNode<D>),
    Remove {
        old: ProofValue<D>,
    },
}

/// Field-level edit inside a batched [`WitnessNode`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum WitnessFieldEdit<D = TreeHash> {
    Leaf {
        old: Option<ProofValue<D>>,
        new: Option<ProofValue<D>>,
    },
    Descend(WitnessNode<D>),
    Repeated {
        old_len: usize,
        untouched: BTreeMap<usize, ProofValue<D>>,
        edits: Vec<WitnessElementEdit<D>>,
    },
    Map {
        untouched: BTreeMap<MapKey, ProofValue<D>>,
        edits: BTreeMap<MapKey, WitnessMapEdit<D>>,
    },
    /// Sparse O(k log_16 N) update chain inside a promoted `PARC3` v2 `Radix16V1` `MerkleMap`.
    MapCollection {
        updates: Vec<KeyedMapUpdateWitness<D>>,
    },
}

/// Batched sparse update witness node (wire layout unsettled per `#3`).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct WitnessNode<D = TreeHash> {
    pub kind: NodeKind,
    pub untouched_fields: BTreeMap<u32, ProofValue<D>>,
    pub edited_fields: BTreeMap<u32, WitnessFieldEdit<D>>,
    pub unknown: Vec<UnknownField>,
}

/// Authenticated opening of the sole remaining sibling bucket when removing a leaf entry
/// leaves its parent internal bucket with `sibling_slots.len() == 1` (layout unsettled per `#3`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum KeyedMapSiblingProof<D = TreeHash> {
    /// Sole sibling is a single-entry `Leaf` bucket, which must collapse upward.
    SingleLeaf(BTreeMap<MapKey, ProofValue<D>>),
    /// Sole sibling is an `Internal` bucket with 1..=16 `MessageDigest` slots (`2..=17`),
    /// so the parent bucket remains uncollapsed.
    InternalSlots(BTreeMap<u32, D>),
    /// Sole sibling is a depth-64 collision `Leaf` bucket with `>= 2` entries,
    /// so the parent bucket remains uncollapsed.
    MultiLeaf(BTreeMap<MapKey, ProofValue<D>>),
}

/// Provisional single-key update witness for `MerkleMap` (layout unsettled per `#3`).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct KeyedMapUpdateWitness<D = TreeHash> {
    pub key: MapKey,
    pub old_value: Option<ProofValue<D>>,
    pub new_value: Option<ProofValue<D>>,
    pub sibling_entries: BTreeMap<MapKey, ProofValue<D>>,
    pub steps: Vec<KeyedMapStep<D>>,
    pub old_len: usize,
    pub old_inner_root: Option<D>,
    /// Required when removing the sole entry of a leaf under an internal bucket with
    /// `steps.last().sibling_slots.len() == 1` (`SingleLeaf` collapses; `InternalSlots` and
    /// depth-64 `MultiLeaf` stay uncollapsed). Must be `None` in all other cases.
    pub sibling_proof: Option<KeyedMapSiblingProof<D>>,
}

// ── NodeView adapter over ProofValue maps ──────────────────────────────────

struct ProofNodeView<'a, D> {
    kind: NodeKind,
    fields: &'a BTreeMap<u32, ProofValue<D>>,
    unknown: &'a [UnknownField],
}

struct ProofRepeatedView<'a, D>(&'a [ProofValue<D>]);
struct ProofMapView<'a, D>(&'a BTreeMap<MapKey, ProofValue<D>>);

struct ProofRepeatedMergedView<'a, D> {
    prefix: &'a [ProofValue<D>],
    item: &'a ProofValue<D>,
    suffix: &'a [ProofValue<D>],
}

struct ProofMapMergedView<'a, D> {
    entries: &'a BTreeMap<MapKey, ProofValue<D>>,
    key: &'a MapKey,
    item: &'a ProofValue<D>,
}

enum MergedExtra<'a, D> {
    Borrowed(&'a ProofValue<D>),
    Owned(ProofValue<D>),
    Repeated(ProofRepeatedMergedView<'a, D>),
    Map(ProofMapMergedView<'a, D>),
}

struct ProofNodeMergedView<'a, D> {
    kind: NodeKind,
    fields: &'a BTreeMap<u32, ProofValue<D>>,
    extra_field_number: u32,
    extra: MergedExtra<'a, D>,
    unknown: &'a [UnknownField],
}

struct BucketMergedMapView<'a, D>(ProofMapMergedView<'a, D>);

fn visit_node_field_value<D: AsRef<[u8]> + Copy, V: FieldVisitor<D>>(
    field_number: u32,
    value: &ProofValue<D>,
    visitor: &mut V,
) -> Result<(), V::Error> {
    match value {
        ProofValue::Scalar(s) => visitor.visit_scalar(field_number, *s),
        ProofValue::BytesInline(b) => visitor.visit_bytes(field_number, b),
        ProofValue::StringInline(s) => visitor.visit_string(field_number, s),
        ProofValue::Stub { kind, digest } => visitor.visit_stub(field_number, *kind, *digest),
        ProofValue::MessageDigest(d) => visitor.visit_message_digest(field_number, *d),
        ProofValue::Repeated(items) => {
            visitor.visit_repeated(field_number, &ProofRepeatedView(items))
        }
        ProofValue::Map(entries) => visitor.visit_map(field_number, &ProofMapView(entries)),
        ProofValue::Collection { len, digest } => visitor.visit_repeated(
            field_number,
            &ProofCollectionView {
                len: *len,
                digest: *digest,
            },
        ),
        ProofValue::MapCollection { len, digest } => {
            visitor.visit_map_collection(field_number, *len, *digest)
        }
    }
}

fn visit_merged_extra<D: AsRef<[u8]> + Copy, V: FieldVisitor<D>>(
    field_number: u32,
    extra: &MergedExtra<'_, D>,
    visitor: &mut V,
) -> Result<(), V::Error> {
    match extra {
        MergedExtra::Borrowed(v) => visit_node_field_value(field_number, v, visitor),
        MergedExtra::Owned(v) => visit_node_field_value(field_number, v, visitor),
        MergedExtra::Repeated(rv) => visitor.visit_repeated(field_number, rv),
        MergedExtra::Map(mv) => visitor.visit_map(field_number, mv),
    }
}

impl<D: AsRef<[u8]> + Copy> RepeatedView<D> for ProofRepeatedMergedView<'_, D> {
    fn len(&self) -> usize {
        self.prefix.len() + 1 + self.suffix.len()
    }

    fn visit_items<V: ValueVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for v in self.prefix {
            visit_proof_value(v, visitor)?;
        }
        visit_proof_value(self.item, visitor)?;
        for v in self.suffix {
            visit_proof_value(v, visitor)?;
        }
        Ok(())
    }
}

impl<D: AsRef<[u8]> + Copy> MapView<D> for ProofMapMergedView<'_, D> {
    fn len(&self) -> usize {
        self.entries.len() + 1
    }

    fn visit_entries<V: MapEntryVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        let mut emitted = false;
        for (k, v) in self.entries {
            if !emitted && self.key < k {
                visitor.begin_entry(self.key.as_ref())?;
                visit_proof_value(self.item, visitor)?;
                emitted = true;
            }
            visitor.begin_entry(k.as_ref())?;
            visit_proof_value(v, visitor)?;
        }
        if !emitted {
            visitor.begin_entry(self.key.as_ref())?;
            visit_proof_value(self.item, visitor)?;
        }
        Ok(())
    }
}

impl<D: AsRef<[u8]> + Copy> NodeView<D> for ProofNodeMergedView<'_, D> {
    fn kind(&self) -> NodeKind {
        self.kind
    }

    fn field_count(&self) -> usize {
        self.fields.len() + 1
    }

    fn visit_fields<V: FieldVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        let mut emitted = false;
        for (&field_number, value) in self.fields {
            if !emitted && self.extra_field_number < field_number {
                visit_merged_extra(self.extra_field_number, &self.extra, visitor)?;
                emitted = true;
            }
            visit_node_field_value(field_number, value, visitor)?;
        }
        if !emitted {
            visit_merged_extra(self.extra_field_number, &self.extra, visitor)?;
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        self.unknown.len()
    }

    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for u in self.unknown {
            visitor.visit_unknown(u.field_number, u.wire_type, &u.raw_bytes)?;
        }
        Ok(())
    }
}

impl<D: AsRef<[u8]> + Copy> NodeView<D> for BucketMergedMapView<'_, D> {
    fn kind(&self) -> NodeKind {
        NodeKind::Bucket
    }

    fn field_count(&self) -> usize {
        1
    }

    fn visit_fields<V: FieldVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        visitor.visit_map(1, &self.0)
    }

    fn unknown_count(&self) -> usize {
        0
    }

    fn visit_unknown<V: UnknownVisitor>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Ok(())
    }
}

impl<D: AsRef<[u8]> + Copy> NodeView<D> for ProofNodeView<'_, D> {
    fn kind(&self) -> NodeKind {
        self.kind
    }

    fn field_count(&self) -> usize {
        self.fields.len()
    }

    fn visit_fields<V: FieldVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (&field_number, value) in self.fields {
            match value {
                ProofValue::Scalar(s) => visitor.visit_scalar(field_number, *s)?,
                ProofValue::BytesInline(b) => visitor.visit_bytes(field_number, b)?,
                ProofValue::StringInline(s) => visitor.visit_string(field_number, s)?,
                ProofValue::Stub { kind, digest } => {
                    visitor.visit_stub(field_number, *kind, *digest)?;
                }
                ProofValue::MessageDigest(d) => visitor.visit_message_digest(field_number, *d)?,
                ProofValue::Repeated(items) => {
                    visitor.visit_repeated(field_number, &ProofRepeatedView(items))?;
                }
                ProofValue::Map(entries) => {
                    visitor.visit_map(field_number, &ProofMapView(entries))?;
                }
                ProofValue::Collection { len, digest } => {
                    visitor.visit_repeated(
                        field_number,
                        &ProofCollectionView {
                            len: *len,
                            digest: *digest,
                        },
                    )?;
                }
                ProofValue::MapCollection { len, digest } => {
                    visitor.visit_map_collection(field_number, *len, *digest)?;
                }
            }
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        self.unknown.len()
    }

    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for u in self.unknown {
            visitor.visit_unknown(u.field_number, u.wire_type, &u.raw_bytes)?;
        }
        Ok(())
    }
}

impl<D: AsRef<[u8]> + Copy> RepeatedView<D> for ProofRepeatedView<'_, D> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_items<V: ValueVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for item in self.0 {
            visit_proof_value(item, visitor)?;
        }
        Ok(())
    }
}

/// A list known only by its collection root: the encoder takes the digest and never visits
/// elements, so a list at or below the inline threshold given this way fails to encode.
struct ProofCollectionView<D> {
    len: usize,
    digest: D,
}

impl<D: AsRef<[u8]> + Copy> RepeatedView<D> for ProofCollectionView<D> {
    fn len(&self) -> usize {
        self.len
    }

    fn visit_items<V: ValueVisitor<D>>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Err(RuleError::InvalidCollectionShape.into())
    }

    fn collection_digest(&self) -> Option<D> {
        Some(self.digest)
    }
}

impl<D: AsRef<[u8]> + Copy> MapView<D> for ProofMapView<'_, D> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_entries<V: MapEntryVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (k, v) in self.0 {
            visitor.begin_entry(k.as_ref())?;
            visit_proof_value(v, visitor)?;
        }
        Ok(())
    }
}

fn visit_proof_value<D: AsRef<[u8]> + Copy, V: ValueVisitor<D>>(
    value: &ProofValue<D>,
    visitor: &mut V,
) -> Result<(), V::Error> {
    match value {
        ProofValue::Scalar(s) => visitor.visit_scalar(*s),
        ProofValue::BytesInline(b) => visitor.visit_bytes(b),
        ProofValue::StringInline(s) => visitor.visit_string(s),
        ProofValue::Stub { kind, digest } => visitor.visit_stub(*kind, *digest),
        ProofValue::MessageDigest(d) => visitor.visit_message_digest(*d),
        ProofValue::Repeated(_)
        | ProofValue::Map(_)
        | ProofValue::Collection { .. }
        | ProofValue::MapCollection { .. } => Err(RuleError::NestedCollection.into()),
    }
}

/// Recompute a list collection root from one element and its [`CollectionPath`].
fn list_root_from_path<H: RuleHasher>(
    index: usize,
    element: ProofValue<H::Digest>,
    path: &CollectionPath<H::Digest>,
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> Result<H::Digest, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    let shape = CollectionShape::v3(path.kind, path.len, mode)?;
    if index >= path.len || path.levels.len() != shape.height() {
        return Err(RuleError::InvalidCollectionShape);
    }
    let (leaf_index, offset) = shape.locate(index);
    let leaf = match path.kind {
        LeafKind::Message => {
            if !path.chunk_before.is_empty() || !path.chunk_after.is_empty() {
                return Err(RuleError::InvalidCollectionShape);
            }
            match element {
                ProofValue::MessageDigest(d)
                | ProofValue::Stub {
                    kind: FieldKindTag::Message,
                    digest: d,
                } => {
                    validate_digest(d, H::ALGORITHM_ID)?;
                    d
                }
                _ => return Err(RuleError::MixedCollection),
            }
        }
        LeafKind::Values => {
            let (_, count) = shape.leaf_elements(leaf_index);
            if path.chunk_before.len() != offset || offset + 1 + path.chunk_after.len() != count {
                return Err(RuleError::InvalidCollectionShape);
            }
            let mut items = Vec::with_capacity(count);
            items.extend(path.chunk_before.iter().cloned());
            items.push(element);
            items.extend(path.chunk_after.iter().cloned());
            hash_list_chunk_generic::<H, _>(&ProofRepeatedView(&items), cfg, mode)?
        }
    };
    let mut cur = leaf;
    let mut pos = leaf_index;
    for (lvl, level) in path.levels.iter().enumerate() {
        let level_len = shape.level_len(lvl);
        let start = pos - pos % COLLECTION_ARITY;
        let size = (level_len - start).min(COLLECTION_ARITY);
        if level.left.len() != pos % COLLECTION_ARITY
            || level.left.len() + 1 + level.right.len() != size
        {
            return Err(RuleError::InvalidCollectionShape);
        }
        let mut group = Vec::with_capacity(size);
        for d in level.left.iter().chain(level.right.iter()) {
            validate_digest(*d, H::ALGORITHM_ID)?;
        }
        group.extend(level.left.iter().copied());
        group.push(cur);
        group.extend(level.right.iter().copied());
        cur = hash_list_node_generic::<H>(mode, &group);
        pos /= COLLECTION_ARITY;
    }
    hash_list_root_generic::<H>(mode, path.kind, path.len, cur)
}

/// Recompute a mode `PLAIN_HASH` map's digest form from one entry and the other entries'
/// digests, as the stub that stands for the whole map field.
fn ph_map_from_entries<H: RuleHasher>(
    key: &MapKey,
    value: ProofValue<H::Digest>,
    before: &[H::Digest],
    after: &[H::Digest],
    cfg: &ChunkTreeConfig,
) -> Result<ProofValue<H::Digest>, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    for d in before.iter().chain(after) {
        validate_digest(*d, H::ALGORITHM_ID)?;
    }
    let item = [value];
    let (k, v) = ph_element_digest_generic::<H, _>(&ProofRepeatedView(&item), cfg)?;
    let own = ph_map_entry_digest_generic::<H>(key.as_ref(), k, &v)?;
    let mut entries = Vec::with_capacity(before.len() + 1 + after.len());
    entries.extend_from_slice(before);
    entries.push(own);
    entries.extend_from_slice(after);
    Ok(ProofValue::Stub {
        kind: FieldKindTag::Map,
        digest: ph_map_digest_generic::<H>(&entries),
    })
}

/// The digest of a mode `NONE` node rebuilt from proof values (the update witnesses and the
/// bucket structures are mode `NONE` only).
pub(crate) fn hash_proof_node<H: RuleHasher>(
    kind: NodeKind,
    fields: &BTreeMap<u32, ProofValue<H::Digest>>,
    unknown: &[UnknownField],
    cfg: &ChunkTreeConfig,
) -> Result<H::Digest, RuleError> {
    hash_proof_node_in::<H>(kind, fields, unknown, cfg, RedactionMode::None)
}

pub(crate) fn hash_proof_node_in<H: RuleHasher>(
    kind: NodeKind,
    fields: &BTreeMap<u32, ProofValue<H::Digest>>,
    unknown: &[UnknownField],
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> Result<H::Digest, RuleError> {
    let view = ProofNodeView {
        kind,
        fields,
        unknown,
    };
    hash_node::<H>(&view, cfg, mode)
}

fn has_uniform_map_keys<D>(entries: &BTreeMap<MapKey, ProofValue<D>>) -> bool {
    let mut first: Option<u8> = None;
    for k in entries.keys() {
        let rank = k.as_ref().discriminant_rank();
        match first {
            None => first = Some(rank),
            Some(r) if r != rank => return false,
            _ => {}
        }
    }
    true
}

fn has_uniform_map_keys_with<D>(
    entries: &BTreeMap<MapKey, ProofValue<D>>,
    extra_key: &MapKey,
) -> bool {
    let expected = extra_key.as_ref().discriminant_rank();
    entries
        .keys()
        .all(|k| k.as_ref().discriminant_rank() == expected)
}

// ── Inclusion Proof Verifiers ──────────────────────────────────────────────

/// Verify a [`FieldProof`] against an expected structural root [`TreeHash`] of a tree of
/// redaction `mode`. The root's algorithm picks the enabled hasher; every digest
/// in the proof must carry the same algorithm.
pub fn verify_proof(
    root: TreeHash,
    proof: &FieldProof<TreeHash>,
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> bool {
    let alg = root.algorithm_id();
    let (Ok(value), Ok(steps)) = (
        try_convert_proof_value_for(&proof.value, alg),
        proof
            .steps
            .iter()
            .map(|s| try_convert_proof_step_for(s, alg))
            .collect::<Result<Vec<_>, _>>(),
    ) else {
        return false;
    };
    let converted = FieldProof {
        path: proof.path.clone(),
        value,
        steps,
    };
    let root_bytes = *root.as_bytes();
    match alg {
        AlgorithmId::SHA256 => verify_proof_with::<Sha256Hasher>(root_bytes, &converted, cfg, mode),
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => verify_proof_with::<Blake3Hasher>(root_bytes, &converted, cfg, mode),
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => {
            verify_proof_with::<Keccak256Hasher>(root_bytes, &converted, cfg, mode)
        }
        _ => false,
    }
}

/// Verify a [`FieldProof`] against an expected structural root of a tree of redaction
/// `mode`, under any [`RuleHasher`].
pub fn verify_proof_with<H: RuleHasher>(
    root: H::Digest,
    proof: &FieldProof<H::Digest>,
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    recompute_proof_root_borrowed::<H>(&proof.value, proof.path.steps(), &proof.steps, cfg, mode)
        == Some(root)
}

fn recompute_proof_root_with<H: RuleHasher>(
    current: ProofValue<H::Digest>,
    path: &FieldPath,
    steps: &[ProofStep<H::Digest>],
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> Option<H::Digest>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    recompute_proof_root_borrowed::<H>(&current, path.steps(), steps, cfg, mode)
}

fn recompute_proof_root_borrowed<H: RuleHasher>(
    initial: &ProofValue<H::Digest>,
    path_steps: &[PathStep],
    steps: &[ProofStep<H::Digest>],
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> Option<H::Digest>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if steps.is_empty() || path_steps.len() != steps.len() {
        return None;
    }

    for (path_step, proof_step) in path_steps.iter().zip(steps.iter()) {
        if path_step != &proof_step.step {
            return None;
        }
    }

    let mut owned_current: Option<ProofValue<H::Digest>> = None;

    for pstep in steps.iter().rev() {
        if pstep.step.field_number == 0
            || pstep.sibling_fields.contains_key(&pstep.step.field_number)
        {
            return None;
        }

        let cur_ref: &ProofValue<H::Digest> = owned_current.as_ref().unwrap_or(initial);

        let extra = match (&pstep.step.subscript, &pstep.collection_siblings) {
            (None, CollectionSiblings::None) => MergedExtra::Borrowed(cur_ref),
            (Some(Subscript::Index(idx)), CollectionSiblings::Repeated { prefix, suffix }) => {
                if prefix.len() != *idx {
                    return None;
                }
                MergedExtra::Repeated(ProofRepeatedMergedView {
                    prefix,
                    item: cur_ref,
                    suffix,
                })
            }
            (Some(Subscript::Key(k)), CollectionSiblings::Map { entries }) => {
                if entries.contains_key(k) || !has_uniform_map_keys_with(entries, k) {
                    return None;
                }
                MergedExtra::Map(ProofMapMergedView {
                    entries,
                    key: k,
                    item: cur_ref,
                })
            }
            (Some(Subscript::Index(idx)), CollectionSiblings::Collection(path)) => {
                let digest =
                    list_root_from_path::<H>(*idx, cur_ref.clone(), path, cfg, mode).ok()?;
                MergedExtra::Owned(ProofValue::Collection {
                    len: path.len,
                    digest,
                })
            }
            (Some(Subscript::Key(k)), CollectionSiblings::MapEntries { before, after })
                if mode == RedactionMode::PlainHash =>
            {
                MergedExtra::Owned(
                    ph_map_from_entries::<H>(k, cur_ref.clone(), before, after, cfg).ok()?,
                )
            }
            (Some(Subscript::Key(k)), CollectionSiblings::MapCollection(km_path)) => {
                if km_path.len == 0
                    || km_path.sibling_entries.contains_key(k)
                    || !has_uniform_map_keys_with(&km_path.sibling_entries, k)
                {
                    return None;
                }
                let rk = keyed_map_radix_sha256(k);
                if !validate_km_steps(&rk, &km_path.steps) {
                    return None;
                }
                let bucket_view = BucketMergedMapView(ProofMapMergedView {
                    entries: &km_path.sibling_entries,
                    key: k,
                    item: cur_ref,
                });
                let leaf_hash = hash_node::<H>(&bucket_view, cfg, RedactionMode::None).ok()?;
                let inner_root = walk_km_steps_up::<H>(leaf_hash, &km_path.steps, cfg)?;
                let digest = hash_map_radix16_root_with::<H>(km_path.len, Some(inner_root)).ok()?;
                MergedExtra::Owned(ProofValue::MapCollection {
                    len: km_path.len,
                    digest,
                })
            }
            _ => return None,
        };

        let merged_view = ProofNodeMergedView {
            kind: pstep.kind,
            fields: &pstep.sibling_fields,
            extra_field_number: pstep.step.field_number,
            extra,
            unknown: &pstep.unknown,
        };
        let node_hash = hash_node::<H>(&merged_view, cfg, mode).ok()?;
        owned_current = Some(ProofValue::MessageDigest(node_hash));
    }

    match owned_current {
        Some(ProofValue::MessageDigest(h)) => Some(h),
        _ => None,
    }
}

/// Verify a SHA-256 [`CollectionProof`] against an expected `MerkleCollection` root.
pub fn verify_collection_proof(
    collection_root: TreeHash,
    proof: &CollectionProof<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> bool {
    let Ok(col_bytes) = sha256_bytes(collection_root) else {
        return false;
    };
    let Ok(root_bytes) = sha256_bytes(proof.root_hash) else {
        return false;
    };
    let (Ok(value), Ok(steps)) = (
        try_convert_proof_value(&proof.proof.value),
        proof
            .proof
            .steps
            .iter()
            .map(try_convert_proof_step)
            .collect::<Result<Vec<_>, _>>(),
    ) else {
        return false;
    };
    let converted = CollectionProof {
        len: proof.len,
        root_hash: root_bytes,
        proof: FieldProof {
            path: proof.proof.path.clone(),
            value,
            steps,
        },
    };
    verify_collection_proof_with::<Sha256Hasher>(col_bytes, &converted, cfg)
}

/// Verify a [`CollectionProof`] against an expected collection root under any [`RuleHasher`].
pub fn verify_collection_proof_with<H: RuleHasher>(
    collection_root: H::Digest,
    proof: &CollectionProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if proof.len == 0 {
        return false;
    }
    let Ok(expected) = hash_collection_root_with::<H>(proof.len, Some(proof.root_hash)) else {
        return false;
    };
    if expected != collection_root {
        return false;
    }
    verify_proof_with::<H>(proof.root_hash, &proof.proof, cfg, RedactionMode::None)
}

// ── Map Field Absence Proof Verifier ───────────────────────────────────────

/// Verify absence of a key in a protobuf `map<K, V>` field inside a message.
/// The root's algorithm picks the hasher (SHA-256, BLAKE3, or Keccak-256).
pub fn verify_map_field_absence(
    root: TreeHash,
    proof: &MapFieldAbsenceProof<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> bool {
    let alg = root.algorithm_id();
    let conv_val = |v: &ProofValue<TreeHash>| try_convert_proof_value_for(v, alg);
    let converted = match proof {
        MapFieldAbsenceProof::FieldAbsent {
            parent_path,
            field_number,
            sibling_fields,
            unknown,
            parent_steps,
        } => {
            let Ok(sibs) = sibling_fields
                .iter()
                .map(|(k, v)| Ok((*k, conv_val(v)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()
            else {
                return false;
            };
            let Ok(steps) = parent_steps
                .iter()
                .map(|s| try_convert_proof_step_for(s, alg))
                .collect::<Result<Vec<_>, _>>()
            else {
                return false;
            };
            MapFieldAbsenceProof::FieldAbsent {
                parent_path: parent_path.clone(),
                field_number: *field_number,
                sibling_fields: sibs,
                unknown: unknown.clone(),
                parent_steps: steps,
            }
        }
        MapFieldAbsenceProof::EntryAbsent {
            path_to_map,
            target_key,
            entries,
            steps,
        } => {
            let Ok(ents) = entries
                .iter()
                .map(|(k, v)| Ok((k.clone(), conv_val(v)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()
            else {
                return false;
            };
            let Ok(steps) = steps
                .iter()
                .map(|s| try_convert_proof_step_for(s, alg))
                .collect::<Result<Vec<_>, _>>()
            else {
                return false;
            };
            MapFieldAbsenceProof::EntryAbsent {
                path_to_map: path_to_map.clone(),
                target_key: target_key.clone(),
                entries: ents,
                steps,
            }
        }
        MapFieldAbsenceProof::MapCollectionAbsent {
            path_to_map,
            proof,
            steps,
        } => {
            let Ok(km_proof) = try_convert_km_absence_for(proof, alg) else {
                return false;
            };
            let Ok(steps) = steps
                .iter()
                .map(|s| try_convert_proof_step_for(s, alg))
                .collect::<Result<Vec<_>, _>>()
            else {
                return false;
            };
            MapFieldAbsenceProof::MapCollectionAbsent {
                path_to_map: path_to_map.clone(),
                proof: km_proof,
                steps,
            }
        }
    };
    let root_bytes = *root.as_bytes();
    match alg {
        AlgorithmId::SHA256 => {
            verify_map_field_absence_with::<Sha256Hasher>(root_bytes, &converted, cfg)
        }
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => {
            verify_map_field_absence_with::<Blake3Hasher>(root_bytes, &converted, cfg)
        }
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => {
            verify_map_field_absence_with::<Keccak256Hasher>(root_bytes, &converted, cfg)
        }
        _ => false,
    }
}

/// Verify absence of a key in a protobuf `map<K, V>` field under any [`RuleHasher`].
pub fn verify_map_field_absence_with<H: RuleHasher>(
    root: H::Digest,
    proof: &MapFieldAbsenceProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    match proof {
        MapFieldAbsenceProof::FieldAbsent {
            parent_path,
            field_number,
            sibling_fields,
            unknown,
            parent_steps,
        } => {
            if *field_number == 0 || sibling_fields.contains_key(field_number) {
                return false;
            }
            let Ok(parent_hash) =
                hash_proof_node::<H>(NodeKind::Message, sibling_fields, unknown, cfg)
            else {
                return false;
            };
            if parent_path.is_empty() {
                return parent_steps.is_empty() && parent_hash == root;
            }
            recompute_proof_root_borrowed::<H>(
                &ProofValue::MessageDigest(parent_hash),
                parent_path.steps(),
                parent_steps,
                cfg,
                RedactionMode::None,
            ) == Some(root)
        }
        MapFieldAbsenceProof::EntryAbsent {
            path_to_map,
            target_key,
            entries,
            steps,
        } => {
            if entries.is_empty() || entries.contains_key(target_key) {
                return false;
            }
            if let Some(last) = path_to_map.steps().last()
                && last.subscript.is_some()
            {
                return false;
            }
            let target_rank = target_key.as_ref().discriminant_rank();
            if entries
                .keys()
                .any(|k| k.as_ref().discriminant_rank() != target_rank)
            {
                return false;
            }
            recompute_proof_root_borrowed::<H>(
                &ProofValue::Map(entries.clone()),
                path_to_map.steps(),
                steps,
                cfg,
                RedactionMode::None,
            ) == Some(root)
        }
        MapFieldAbsenceProof::MapCollectionAbsent {
            path_to_map,
            proof,
            steps,
        } => {
            if let Some(last) = path_to_map.steps().last()
                && last.subscript.is_some()
            {
                return false;
            }
            let (len, inner) = match proof {
                KeyedMapAbsenceProof::Empty => (0usize, None),
                KeyedMapAbsenceProof::EmptySlot {
                    len, inner_root, ..
                }
                | KeyedMapAbsenceProof::LeafMismatch {
                    len, inner_root, ..
                } => (*len, Some(*inner_root)),
            };
            let Ok(map_root) = hash_map_radix16_root_with::<H>(len, inner) else {
                return false;
            };
            if !verify_radix16_v1_absence_with::<H>(map_root, proof, cfg) {
                return false;
            }
            recompute_proof_root_borrowed::<H>(
                &ProofValue::MapCollection {
                    len,
                    digest: map_root,
                },
                path_to_map.steps(),
                steps,
                cfg,
                RedactionMode::None,
            ) == Some(root)
        }
    }
}

// ── Byte-Range Inclusion Proof Verifiers ───────────────────────────────────

/// Verify a standalone [`ByteRangeProof`] against the committed value digest (`protoarc:v3:bytes`
/// or `protoarc:v3:string`). The digest's algorithm selects the enabled hasher.
pub fn verify_byte_range_proof(
    value_digest: TreeHash,
    proof: &ByteRangeProof<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> bool {
    let alg = value_digest.algorithm_id();
    let Ok(converted) = try_convert_byte_range_proof_for(proof, alg) else {
        return false;
    };
    let digest_bytes = *value_digest.as_bytes();
    match alg {
        AlgorithmId::SHA256 => {
            verify_byte_range_proof_with::<Sha256Hasher>(digest_bytes, &converted, cfg)
        }
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => {
            verify_byte_range_proof_with::<Blake3Hasher>(digest_bytes, &converted, cfg)
        }
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => {
            verify_byte_range_proof_with::<Keccak256Hasher>(digest_bytes, &converted, cfg)
        }
        _ => false,
    }
}

/// Verify a standalone [`ByteRangeProof`] under commitment hasher `H`.
pub fn verify_byte_range_proof_with<H: RuleHasher>(
    value_digest: H::Digest,
    proof: &ByteRangeProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if cfg.validate().is_err() {
        return false;
    }
    let Ok(total_usize) = usize::try_from(proof.total_len) else {
        return false;
    };

    if proof.inline {
        if total_usize > cfg.inline_bytes_threshold
            || !proof.levels.is_empty()
            || proof.chunks.len() != 1
            || proof.chunks[0].len() != total_usize
            || proof.opened != ByteRange::bounded(0, proof.total_len)
        {
            return false;
        }
        if proof.is_string && core::str::from_utf8(&proof.chunks[0]).is_err() {
            return false;
        }
        let tag = if proof.is_string {
            TAG_STRING_ROOT
        } else {
            TAG_BYTES_ROOT
        };
        return hash_inline_leaf::<H>(tag, &proof.chunks[0]) == value_digest;
    }

    let chunk_size = cfg.chunk_size as u64;
    let arity = cfg.arity as u64;
    let num_leaves = if proof.total_len == 0 {
        1u64
    } else {
        proof.total_len.div_ceil(chunk_size)
    };
    let req = proof.requested.resolve(total_usize);
    let (first_chunk, last_chunk_excl) = if req.is_empty() {
        let idx = ((req.start as u64) / chunk_size).min(num_leaves - 1);
        (idx, idx + 1)
    } else {
        let first = (req.start as u64) / chunk_size;
        let last_excl = (req.end as u64).div_ceil(chunk_size);
        (first, last_excl)
    };
    if last_chunk_excl > num_leaves || first_chunk >= last_chunk_excl {
        return false;
    }
    let expected_opened = ByteRange::bounded(
        first_chunk * chunk_size,
        (last_chunk_excl * chunk_size).min(proof.total_len),
    );
    if proof.opened != expected_opened {
        return false;
    }
    let expected_chunk_count = (last_chunk_excl - first_chunk) as usize;
    if proof.chunks.len() != expected_chunk_count {
        return false;
    }

    let mut cur_window = Vec::with_capacity(expected_chunk_count);
    for (i, chunk) in proof.chunks.iter().enumerate() {
        let c_idx = first_chunk + i as u64;
        let c_start = c_idx * chunk_size;
        let c_end = (c_start + chunk_size).min(proof.total_len);
        let expected_len = (c_end - c_start) as usize;
        if chunk.len() != expected_len {
            return false;
        }
        cur_window.push(hash_chunk_leaf_generic::<H>(proof.is_string, chunk));
    }

    let mut level_count = num_leaves;
    let mut win_start = first_chunk;
    let mut win_end = last_chunk_excl;
    let mut level_iter = proof.levels.iter();

    while level_count > 1 {
        let Some(sibs) = level_iter.next() else {
            return false;
        };
        let group_start = (win_start / arity) * arity;
        let group_end = (((win_end - 1) / arity) * arity + arity).min(level_count);
        let expected_left = (win_start - group_start) as usize;
        let expected_right = (group_end - win_end) as usize;
        if sibs.left.len() != expected_left || sibs.right.len() != expected_right {
            return false;
        }
        for d in sibs.left.iter().chain(sibs.right.iter()) {
            if validate_digest(*d, H::ALGORITHM_ID).is_err() {
                return false;
            }
        }
        let mut combined =
            Vec::with_capacity(sibs.left.len() + cur_window.len() + sibs.right.len());
        combined.extend_from_slice(&sibs.left);
        combined.extend_from_slice(&cur_window);
        combined.extend_from_slice(&sibs.right);

        let mut next_window = Vec::with_capacity(combined.len().div_ceil(cfg.arity));
        for group in combined.chunks(cfg.arity) {
            next_window.push(hash_chunk_node_generic::<H>(proof.is_string, group));
        }
        cur_window = next_window;
        win_start = group_start / arity;
        win_end = (group_end - 1) / arity + 1;
        level_count = level_count.div_ceil(arity);
    }

    if level_iter.next().is_some() || cur_window.len() != 1 {
        return false;
    }
    hash_chunk_root_generic::<H>(proof.is_string, total_usize, cur_window[0]) == value_digest
}

/// Verify a composed [`FieldByteRangeProof`] against a top-level `ProtoArc` root hash
/// (SHA-256, BLAKE3, or Keccak-256).
pub fn verify_field_byte_range_proof(
    root: TreeHash,
    proof: &FieldByteRangeProof<TreeHash>,
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> bool {
    let alg = root.algorithm_id();
    let (Ok(value), Ok(steps), Ok(range_proof)) = (
        try_convert_proof_value_for(&proof.field_proof.value, alg),
        proof
            .field_proof
            .steps
            .iter()
            .map(|s| try_convert_proof_step_for(s, alg))
            .collect::<Result<Vec<_>, _>>(),
        try_convert_byte_range_proof_for(&proof.range_proof, alg),
    ) else {
        return false;
    };
    let converted = FieldByteRangeProof {
        field_proof: FieldProof {
            path: proof.field_proof.path.clone(),
            value,
            steps,
        },
        range_proof,
    };
    let root_bytes = *root.as_bytes();
    match alg {
        AlgorithmId::SHA256 => {
            verify_field_byte_range_proof_with::<Sha256Hasher>(root_bytes, &converted, cfg, mode)
        }
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => {
            verify_field_byte_range_proof_with::<Blake3Hasher>(root_bytes, &converted, cfg, mode)
        }
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => {
            verify_field_byte_range_proof_with::<Keccak256Hasher>(root_bytes, &converted, cfg, mode)
        }
        _ => false,
    }
}

/// Verify a composed [`FieldByteRangeProof`] against a top-level `ProtoArc` root under `H`.
pub fn verify_field_byte_range_proof_with<H: RuleHasher>(
    root: H::Digest,
    proof: &FieldByteRangeProof<H::Digest>,
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if proof.field_proof.path.has_byte_range() {
        return false;
    }
    if !verify_proof_with::<H>(root, &proof.field_proof, cfg, mode) {
        return false;
    }
    match &proof.field_proof.value {
        ProofValue::BytesInline(b) => {
            if b.len() > cfg.inline_bytes_threshold {
                return false;
            }
            proof.range_proof.inline
                && !proof.range_proof.is_string
                && proof.range_proof.total_len == b.len() as u64
                && proof.range_proof.levels.is_empty()
                && proof.range_proof.opened == ByteRange::bounded(0, b.len() as u64)
                && proof.range_proof.chunks.len() == 1
                && proof.range_proof.chunks[0] == *b
        }
        ProofValue::StringInline(s) => {
            if s.len() > cfg.inline_bytes_threshold {
                return false;
            }
            proof.range_proof.inline
                && proof.range_proof.is_string
                && proof.range_proof.total_len == s.len() as u64
                && proof.range_proof.levels.is_empty()
                && proof.range_proof.opened == ByteRange::bounded(0, s.len() as u64)
                && proof.range_proof.chunks.len() == 1
                && proof.range_proof.chunks[0] == s.as_bytes()
        }
        ProofValue::Stub {
            kind: FieldKindTag::BytesTree,
            digest,
        } => {
            !proof.range_proof.inline
                && !proof.range_proof.is_string
                && proof.range_proof.total_len > cfg.inline_bytes_threshold as u64
                && verify_byte_range_proof_with::<H>(*digest, &proof.range_proof, cfg)
        }
        ProofValue::Stub {
            kind: FieldKindTag::StringTree,
            digest,
        } => {
            !proof.range_proof.inline
                && proof.range_proof.is_string
                && proof.range_proof.total_len > cfg.inline_bytes_threshold as u64
                && verify_byte_range_proof_with::<H>(*digest, &proof.range_proof, cfg)
        }
        _ => false,
    }
}

/// Verify a [`FieldByteRangeUpdateWitness`] against `old_root` (SHA-256, BLAKE3, or Keccak-256)
/// and compute the authenticated post-overwrite `ProtoArc` root [`TreeHash`].
pub fn verify_and_update_field_byte_range(
    old_root: TreeHash,
    witness: &FieldByteRangeUpdateWitness<TreeHash>,
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> Result<TreeHash, RuleError> {
    let alg = old_root.algorithm_id();
    let value = try_convert_proof_value_for(&witness.proof.field_proof.value, alg)?;
    let steps = witness
        .proof
        .field_proof
        .steps
        .iter()
        .map(|s| try_convert_proof_step_for(s, alg))
        .collect::<Result<Vec<_>, _>>()?;
    let range_proof = try_convert_byte_range_proof_for(&witness.proof.range_proof, alg)?;
    let converted = FieldByteRangeUpdateWitness {
        proof: FieldByteRangeProof {
            field_proof: FieldProof {
                path: witness.proof.field_proof.path.clone(),
                value,
                steps,
            },
            range_proof,
        },
        overwrite_start: witness.overwrite_start,
        new_bytes: witness.new_bytes.clone(),
    };
    let root_bytes = *old_root.as_bytes();
    let next = match alg {
        AlgorithmId::SHA256 => verify_and_update_field_byte_range_with::<Sha256Hasher>(
            root_bytes, &converted, cfg, mode,
        )?,
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => verify_and_update_field_byte_range_with::<Blake3Hasher>(
            root_bytes, &converted, cfg, mode,
        )?,
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => verify_and_update_field_byte_range_with::<Keccak256Hasher>(
            root_bytes, &converted, cfg, mode,
        )?,
        _ => return Err(RuleError::InvalidAlgorithmId(alg.as_u8())),
    };
    Ok(TreeHash::with_algorithm_id(alg, next))
}

/// Verify a [`FieldByteRangeUpdateWitness`] against `old_root` under `H` and compute the new root.
pub fn verify_and_update_field_byte_range_with<H: RuleHasher>(
    old_root: H::Digest,
    witness: &FieldByteRangeUpdateWitness<H::Digest>,
    cfg: &ChunkTreeConfig,
    mode: RedactionMode,
) -> Result<H::Digest, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if !verify_field_byte_range_proof_with::<H>(old_root, &witness.proof, cfg, mode) {
        return Err(RuleError::WitnessMismatch);
    }
    let rp = &witness.proof.range_proof;
    let open_start = rp.opened.start;
    let open_end = rp.opened.end.ok_or(RuleError::WitnessMismatch)?;
    let overwrite_end = witness
        .overwrite_start
        .checked_add(witness.new_bytes.len() as u64)
        .ok_or(RuleError::WitnessMismatch)?;
    if witness.overwrite_start < open_start || overwrite_end > open_end {
        return Err(RuleError::WitnessMismatch);
    }
    if witness.new_bytes.is_empty() {
        return Ok(old_root);
    }

    let rel_start = usize::try_from(witness.overwrite_start - open_start)
        .map_err(|_| RuleError::WitnessMismatch)?;
    let rel_end = rel_start
        .checked_add(witness.new_bytes.len())
        .ok_or(RuleError::WitnessMismatch)?;

    let new_leaf_pv = if rp.inline {
        let mut buf = rp.chunks[0].clone();
        if rel_end > buf.len() {
            return Err(RuleError::WitnessMismatch);
        }
        buf[rel_start..rel_end].copy_from_slice(&witness.new_bytes);
        if rp.is_string {
            let s = core::str::from_utf8(&buf).map_err(|_| RuleError::WitnessMismatch)?;
            ProofValue::StringInline(String::from(s))
        } else {
            ProofValue::BytesInline(buf)
        }
    } else {
        let total_usize = usize::try_from(rp.total_len).map_err(|_| RuleError::WitnessMismatch)?;
        let opened_len =
            usize::try_from(open_end - open_start).map_err(|_| RuleError::WitnessMismatch)?;
        let mut old_opened = Vec::with_capacity(opened_len);
        for chunk in &rp.chunks {
            old_opened.extend_from_slice(chunk);
        }
        if old_opened.len() != opened_len || rel_end > old_opened.len() {
            return Err(RuleError::WitnessMismatch);
        }
        let mut new_opened = old_opened.clone();
        new_opened[rel_start..rel_end].copy_from_slice(&witness.new_bytes);

        if rp.is_string {
            let k = if open_start == 0 {
                0
            } else {
                old_opened
                    .iter()
                    .take(3)
                    .take_while(|&&b| (b & 0xC0) == 0x80)
                    .count()
            };
            let valid_end = match core::str::from_utf8(&old_opened[k..]) {
                Ok(_) => old_opened.len(),
                Err(e) if open_end < rp.total_len && e.error_len().is_none() => k + e.valid_up_to(),
                Err(_) => return Err(RuleError::WitnessMismatch),
            };
            if new_opened[..k] != old_opened[..k]
                || new_opened[valid_end..] != old_opened[valid_end..]
                || core::str::from_utf8(&new_opened[k..valid_end]).is_err()
            {
                return Err(RuleError::WitnessMismatch);
            }
        }

        let chunk_size = cfg.chunk_size as u64;
        let arity = cfg.arity as u64;
        let num_leaves = rp.total_len.div_ceil(chunk_size);
        let first_chunk = open_start / chunk_size;
        let last_chunk_excl = first_chunk + rp.chunks.len() as u64;

        let mut cur_window = Vec::with_capacity(rp.chunks.len());
        let mut cursor = 0usize;
        for chunk in &rp.chunks {
            let next_cursor = cursor + chunk.len();
            cur_window.push(hash_chunk_leaf_generic::<H>(
                rp.is_string,
                &new_opened[cursor..next_cursor],
            ));
            cursor = next_cursor;
        }

        let mut level_count = num_leaves;
        let mut win_start = first_chunk;
        let mut win_end = last_chunk_excl;
        for sibs in &rp.levels {
            let group_start = (win_start / arity) * arity;
            let group_end = (((win_end - 1) / arity) * arity + arity).min(level_count);
            let mut combined =
                Vec::with_capacity(sibs.left.len() + cur_window.len() + sibs.right.len());
            combined.extend_from_slice(&sibs.left);
            combined.extend_from_slice(&cur_window);
            combined.extend_from_slice(&sibs.right);

            let mut next_window = Vec::with_capacity(combined.len().div_ceil(cfg.arity));
            for group in combined.chunks(cfg.arity) {
                next_window.push(hash_chunk_node_generic::<H>(rp.is_string, group));
            }
            cur_window = next_window;
            win_start = group_start / arity;
            win_end = (group_end - 1) / arity + 1;
            level_count = level_count.div_ceil(arity);
        }

        if cur_window.len() != 1 {
            return Err(RuleError::WitnessMismatch);
        }
        let new_digest = hash_chunk_root_generic::<H>(rp.is_string, total_usize, cur_window[0]);
        ProofValue::Stub {
            kind: if rp.is_string {
                FieldKindTag::StringTree
            } else {
                FieldKindTag::BytesTree
            },
            digest: new_digest,
        }
    };

    recompute_proof_root_with::<H>(
        new_leaf_pv,
        &witness.proof.field_proof.path,
        &witness.proof.field_proof.steps,
        cfg,
        mode,
    )
    .ok_or(RuleError::WitnessMismatch)
}

// ── Keyed Map Inclusion / Absence / Update Verifiers (Provisional) ─────────

/// Deterministic radix digest of a `MapKey` for `MerkleMap` lookup/proofs.
///
/// Under `MapScheme::Radix16V1`, routing is fixed to SHA-256 via [`keyed_map_radix_sha256`]
/// so one physical trie topology serves every commitment algorithm (SHA-256, BLAKE3, etc.).
pub fn keyed_map_radix<H: RuleHasher>(key: &MapKey) -> H::Digest {
    let mut sink = HasherSink::<H>::new();
    sink.0.update(TAG_MAP_KEY);
    let _ = write_map_key(key.as_ref(), &mut sink);
    sink.finalize()
}

/// Fixed SHA-256 routing digest of a `MapKey` for `MapScheme::Radix16V1` (independent of
/// the commitment hasher `H`).
pub fn keyed_map_radix_sha256(key: &MapKey) -> [u8; 32] {
    keyed_map_radix::<Sha256Hasher>(key)
}

#[inline]
fn radix16_v1_routing_digest<H: RuleHasher>(key: &MapKey) -> [u8; 32]
where
    H::Digest: AsRef<[u8]>,
{
    if H::ALGORITHM_ID == AlgorithmId::SHA256 {
        let d = keyed_map_radix::<H>(key);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    } else {
        keyed_map_radix_sha256(key)
    }
}

#[inline]
fn nibble_at(bytes: &[u8], depth: usize) -> Option<u8> {
    let byte_idx = depth / 2;
    let b = *bytes.get(byte_idx)?;
    if depth.is_multiple_of(2) {
        Some(b >> 4)
    } else {
        Some(b & 0x0f)
    }
}

/// Verify a provisional `MerkleMap` inclusion proof (SHA-256).
pub fn verify_keyed_map_inclusion(
    root: TreeHash,
    proof: &KeyedMapInclusionProof<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> bool {
    let Ok(root_bytes) = sha256_bytes(root) else {
        return false;
    };
    let Ok(inner_bytes) = sha256_bytes(proof.inner_root) else {
        return false;
    };
    let (Ok(value), Ok(sibling_entries), Ok(steps)) = (
        try_convert_proof_value(&proof.value),
        proof
            .sibling_entries
            .iter()
            .map(|(k, v)| Ok((k.clone(), try_convert_proof_value(v)?)))
            .collect::<Result<BTreeMap<_, _>, RuleError>>(),
        proof
            .steps
            .iter()
            .map(try_convert_km_step)
            .collect::<Result<Vec<_>, _>>(),
    ) else {
        return false;
    };
    let converted = KeyedMapInclusionProof {
        key: proof.key.clone(),
        value,
        sibling_entries,
        steps,
        len: proof.len,
        inner_root: inner_bytes,
    };
    verify_keyed_map_inclusion_with::<Sha256Hasher>(root_bytes, &converted, cfg)
}

/// Verify a provisional `MerkleMap` inclusion proof under commitment hasher `H` (routing with `H`).
///
/// For `PARC3` v2 promoted maps (`MapScheme::Radix16V1`), use [`verify_radix16_v1_inclusion_with`],
/// which fixes routing to SHA-256 and binds the dedicated `protoarc:v3:map:radix16:v1` domain.
pub fn verify_keyed_map_inclusion_with<H: RuleHasher>(
    root: H::Digest,
    proof: &KeyedMapInclusionProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    verify_keyed_map_inclusion_inner::<H, H>(root, proof, cfg, false)
}

/// Verify a `PARC3` v2 (`MapScheme::Radix16V1`) map inclusion proof under any commitment
/// hasher `H`, with routing fixed to SHA-256 and root domain `protoarc:v3:map:radix16:v1`.
pub fn verify_radix16_v1_inclusion_with<H: RuleHasher>(
    root: H::Digest,
    proof: &KeyedMapInclusionProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    verify_keyed_map_inclusion_inner::<H, Sha256Hasher>(root, proof, cfg, true)
}

fn verify_keyed_map_inclusion_inner<H: RuleHasher, R: RuleHasher>(
    root: H::Digest,
    proof: &KeyedMapInclusionProof<H::Digest>,
    cfg: &ChunkTreeConfig,
    radix16_v1_domain: bool,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
    R::Digest: AsRef<[u8]>,
{
    if proof.len == 0 || proof.sibling_entries.contains_key(&proof.key) {
        return false;
    }
    let expected_root_res = if radix16_v1_domain {
        crate::chunk::hash_map_radix16_root_with::<H>(proof.len, Some(proof.inner_root))
    } else {
        hash_collection_root_with::<H>(proof.len, Some(proof.inner_root))
    };
    let Ok(expected_root) = expected_root_res else {
        return false;
    };
    if expected_root != root {
        return false;
    }

    let rk = keyed_map_radix::<R>(&proof.key);
    if !validate_km_steps(rk.as_ref(), &proof.steps) {
        return false;
    }

    let mut entries = proof.sibling_entries.clone();
    entries.insert(proof.key.clone(), proof.value.clone());
    if !has_uniform_map_keys(&entries) {
        return false;
    }
    let mut leaf_fields = BTreeMap::new();
    leaf_fields.insert(1u32, ProofValue::Map(entries));
    let Ok(leaf_hash) = hash_proof_node::<H>(NodeKind::Bucket, &leaf_fields, &[], cfg) else {
        return false;
    };

    let Some(computed_inner) = walk_km_steps_up::<H>(leaf_hash, &proof.steps, cfg) else {
        return false;
    };
    computed_inner == proof.inner_root
}

/// Verify a provisional `MerkleMap` absence proof (SHA-256).
pub fn verify_keyed_map_absence(
    root: TreeHash,
    proof: &KeyedMapAbsenceProof<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> bool {
    let Ok(root_bytes) = sha256_bytes(root) else {
        return false;
    };
    let converted = match proof {
        KeyedMapAbsenceProof::Empty => KeyedMapAbsenceProof::Empty,
        KeyedMapAbsenceProof::EmptySlot {
            key,
            steps,
            len,
            inner_root,
        } => {
            let Ok(inner_bytes) = sha256_bytes(*inner_root) else {
                return false;
            };
            let Ok(steps) = steps
                .iter()
                .map(try_convert_km_step)
                .collect::<Result<Vec<_>, _>>()
            else {
                return false;
            };
            KeyedMapAbsenceProof::EmptySlot {
                key: key.clone(),
                steps,
                len: *len,
                inner_root: inner_bytes,
            }
        }
        KeyedMapAbsenceProof::LeafMismatch {
            key,
            leaf_entries,
            steps,
            len,
            inner_root,
        } => {
            let Ok(inner_bytes) = sha256_bytes(*inner_root) else {
                return false;
            };
            let Ok(leaf_entries) = leaf_entries
                .iter()
                .map(|(k, v)| Ok((k.clone(), try_convert_proof_value(v)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()
            else {
                return false;
            };
            let Ok(steps) = steps
                .iter()
                .map(try_convert_km_step)
                .collect::<Result<Vec<_>, _>>()
            else {
                return false;
            };
            KeyedMapAbsenceProof::LeafMismatch {
                key: key.clone(),
                leaf_entries,
                steps,
                len: *len,
                inner_root: inner_bytes,
            }
        }
    };
    verify_keyed_map_absence_with::<Sha256Hasher>(root_bytes, &converted, cfg)
}

/// Verify a provisional `MerkleMap` absence proof under any [`RuleHasher`] (routing with `H`).
pub fn verify_keyed_map_absence_with<H: RuleHasher>(
    root: H::Digest,
    proof: &KeyedMapAbsenceProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    verify_keyed_map_absence_inner::<H, H>(root, proof, cfg, false)
}

/// Verify a `PARC3` v2 (`MapScheme::Radix16V1`) map absence proof under any commitment
/// hasher `H`, with routing fixed to SHA-256 and root domain `protoarc:v3:map:radix16:v1`.
pub fn verify_radix16_v1_absence_with<H: RuleHasher>(
    root: H::Digest,
    proof: &KeyedMapAbsenceProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    verify_keyed_map_absence_inner::<H, Sha256Hasher>(root, proof, cfg, true)
}

fn verify_keyed_map_absence_inner<H: RuleHasher, R: RuleHasher>(
    root: H::Digest,
    proof: &KeyedMapAbsenceProof<H::Digest>,
    cfg: &ChunkTreeConfig,
    radix16_v1_domain: bool,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
    R::Digest: AsRef<[u8]>,
{
    let hash_root = |len: usize, inner: Option<H::Digest>| -> Result<H::Digest, RuleError> {
        if radix16_v1_domain {
            crate::chunk::hash_map_radix16_root_with::<H>(len, inner)
        } else {
            hash_collection_root_with::<H>(len, inner)
        }
    };
    match proof {
        KeyedMapAbsenceProof::Empty => hash_root(0, None).is_ok_and(|h| h == root),
        KeyedMapAbsenceProof::EmptySlot {
            key,
            steps,
            len,
            inner_root,
        } => {
            if *len == 0 || steps.is_empty() {
                return false;
            }
            let Ok(expected_root) = hash_root(*len, Some(*inner_root)) else {
                return false;
            };
            if expected_root != root {
                return false;
            }
            let rk = keyed_map_radix::<R>(key);
            if !validate_km_steps(rk.as_ref(), steps) {
                return false;
            }
            let Some((last, parent_steps)) = steps.split_last() else {
                return false;
            };
            if last.sibling_slots.is_empty() || !valid_km_slots(&last.sibling_slots) {
                return false;
            }
            let slot = u32::from(last.nibble) + 2;
            if last.sibling_slots.contains_key(&slot) {
                return false;
            }
            let Ok(mut cur) = hash_proof_node::<H>(NodeKind::Bucket, &last.sibling_slots, &[], cfg)
            else {
                return false;
            };
            let Some(computed_inner) = walk_km_steps_up::<H>(cur, parent_steps, cfg) else {
                return false;
            };
            cur = computed_inner;
            cur == *inner_root
        }
        KeyedMapAbsenceProof::LeafMismatch {
            key,
            leaf_entries,
            steps,
            len,
            inner_root,
        } => {
            if *len == 0 || leaf_entries.is_empty() || leaf_entries.contains_key(key) {
                return false;
            }
            let Ok(expected_root) = hash_root(*len, Some(*inner_root)) else {
                return false;
            };
            if expected_root != root {
                return false;
            }
            let rk = keyed_map_radix::<R>(key);
            if !validate_km_steps(rk.as_ref(), steps) {
                return false;
            }
            for k in leaf_entries.keys() {
                let other_rk = keyed_map_radix::<R>(k);
                for (depth, step) in steps.iter().enumerate() {
                    if nibble_at(other_rk.as_ref(), depth) != Some(step.nibble) {
                        return false;
                    }
                }
            }
            let mut leaf_fields = BTreeMap::new();
            leaf_fields.insert(1u32, ProofValue::Map(leaf_entries.clone()));
            let Ok(leaf_hash) = hash_proof_node::<H>(NodeKind::Bucket, &leaf_fields, &[], cfg)
            else {
                return false;
            };
            let Some(computed_inner) = walk_km_steps_up::<H>(leaf_hash, steps, cfg) else {
                return false;
            };
            computed_inner == *inner_root
        }
    }
}

fn valid_km_slots<D>(slots: &BTreeMap<u32, ProofValue<D>>) -> bool {
    slots.keys().all(|&s| (2..=17).contains(&s))
}

fn validate_km_steps<D>(radix: &[u8], steps: &[KeyedMapStep<D>]) -> bool {
    for (depth, step) in steps.iter().enumerate() {
        if step.nibble >= 16 || nibble_at(radix, depth) != Some(step.nibble) {
            return false;
        }
        let slot = u32::from(step.nibble) + 2;
        if step.sibling_slots.contains_key(&slot) || !valid_km_slots(&step.sibling_slots) {
            return false;
        }
    }
    true
}

fn walk_km_steps_up<H: RuleHasher>(
    mut cur: H::Digest,
    steps: &[KeyedMapStep<H::Digest>],
    cfg: &ChunkTreeConfig,
) -> Option<H::Digest>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    for step in steps.iter().rev() {
        let slot = u32::from(step.nibble) + 2;
        if step.sibling_slots.contains_key(&slot) {
            return None;
        }
        let merged = ProofNodeMergedView {
            kind: NodeKind::Bucket,
            fields: &step.sibling_slots,
            extra_field_number: slot,
            extra: MergedExtra::Owned(ProofValue::MessageDigest(cur)),
            unknown: &[],
        };
        cur = hash_node::<H>(&merged, cfg, RedactionMode::None).ok()?;
    }
    Some(cur)
}

// ── Single-Path & Batched Update Witness Verifiers ─────────────────────────

/// Verify a single-path [`UpdateWitness`] against `old_root` (SHA-256) and compute the new root.
pub fn verify_and_update_root_sha256(
    old_root: TreeHash,
    witness: &UpdateWitness<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Result<TreeHash, RuleError> {
    let old_root_bytes = sha256_bytes(old_root)?;
    let converted = UpdateWitness {
        path: witness.path.clone(),
        op: match &witness.op {
            WitnessOp::Set { old, new } => WitnessOp::Set {
                old: old.as_ref().map(try_convert_proof_value).transpose()?,
                new: try_convert_proof_value(new)?,
            },
            WitnessOp::Insert { new } => WitnessOp::Insert {
                new: try_convert_proof_value(new)?,
            },
            WitnessOp::Remove { old } => WitnessOp::Remove {
                old: try_convert_proof_value(old)?,
            },
        },
        steps: witness
            .steps
            .iter()
            .map(try_convert_proof_step)
            .collect::<Result<Vec<_>, _>>()?,
    };
    let next = verify_and_update_root::<Sha256Hasher>(old_root_bytes, &converted, cfg)?;
    Ok(TreeHash::sha256(next))
}

/// Verify a single-path [`UpdateWitness`] against `old_root` under `H` and compute the new root.
pub fn verify_and_update_root<H: RuleHasher>(
    old_root: H::Digest,
    witness: &UpdateWitness<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> Result<H::Digest, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if witness.steps.is_empty() || witness.path.steps().len() != witness.steps.len() {
        return Err(RuleError::WitnessMismatch);
    }
    for (p, s) in witness.path.steps().iter().zip(witness.steps.iter()) {
        if p != &s.step
            || s.step.field_number == 0
            || s.sibling_fields.contains_key(&s.step.field_number)
        {
            return Err(RuleError::WitnessMismatch);
        }
    }

    let (leaf_step, ancestors) = witness
        .steps
        .split_last()
        .ok_or(RuleError::WitnessMismatch)?;

    let (old_leaf_opt, new_leaf_opt) = match &witness.op {
        WitnessOp::Set { old, new } => {
            let next = if new.is_empty_collection() {
                None
            } else {
                Some(new.clone())
            };
            (old.clone(), next)
        }
        WitnessOp::Insert { new } => {
            let next = if new.is_empty_collection() {
                None
            } else {
                Some(new.clone())
            };
            (None, next)
        }
        WitnessOp::Remove { old } => (Some(old.clone()), None),
    };

    let (mut old_cur, mut new_cur) =
        apply_leaf_step::<H>(leaf_step, old_leaf_opt, new_leaf_opt, cfg)?;

    for step in ancestors.iter().rev() {
        if step.step.subscript.is_some() {
            let mut old_fields = step.sibling_fields.clone();
            let mut new_fields = step.sibling_fields.clone();
            let old_col = reconstruct_collection_step(
                &step.step,
                &step.collection_siblings,
                Some(ProofValue::MessageDigest(old_cur)),
            )?;
            let new_col = reconstruct_collection_step(
                &step.step,
                &step.collection_siblings,
                Some(ProofValue::MessageDigest(new_cur)),
            )?;
            if let Some(v) = old_col {
                old_fields.insert(step.step.field_number, v);
            }
            if let Some(v) = new_col {
                new_fields.insert(step.step.field_number, v);
            }
            old_cur = hash_proof_node::<H>(step.kind, &old_fields, &step.unknown, cfg)?;
            new_cur = hash_proof_node::<H>(step.kind, &new_fields, &step.unknown, cfg)?;
        } else {
            let mut old_fields = step.sibling_fields.clone();
            old_fields.insert(step.step.field_number, ProofValue::MessageDigest(old_cur));
            let mut new_fields = step.sibling_fields.clone();
            new_fields.insert(step.step.field_number, ProofValue::MessageDigest(new_cur));
            old_cur = hash_proof_node::<H>(step.kind, &old_fields, &step.unknown, cfg)?;
            new_cur = hash_proof_node::<H>(step.kind, &new_fields, &step.unknown, cfg)?;
        }
    }

    if old_cur != old_root {
        return Err(RuleError::WitnessMismatch);
    }
    Ok(new_cur)
}

fn apply_leaf_step<H: RuleHasher>(
    step: &ProofStep<H::Digest>,
    old_val: Option<ProofValue<H::Digest>>,
    new_val: Option<ProofValue<H::Digest>>,
    cfg: &ChunkTreeConfig,
) -> Result<(H::Digest, H::Digest), RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    let mut old_fields = step.sibling_fields.clone();
    let mut new_fields = step.sibling_fields.clone();

    match (&step.step.subscript, &step.collection_siblings) {
        (None, CollectionSiblings::None) => {
            if let Some(v) = old_val {
                old_fields.insert(step.step.field_number, v);
            }
            if let Some(v) = new_val {
                new_fields.insert(step.step.field_number, v);
            }
        }
        (Some(Subscript::Index(_)), CollectionSiblings::Repeated { .. })
        | (Some(Subscript::Key(_)), CollectionSiblings::Map { .. }) => {
            if let Some(v) =
                reconstruct_collection_step(&step.step, &step.collection_siblings, old_val)?
            {
                old_fields.insert(step.step.field_number, v);
            }
            if let Some(v) =
                reconstruct_collection_step(&step.step, &step.collection_siblings, new_val)?
            {
                new_fields.insert(step.step.field_number, v);
            }
        }
        _ => return Err(RuleError::WitnessMismatch),
    }

    let old_hash = hash_proof_node::<H>(step.kind, &old_fields, &step.unknown, cfg)?;
    let new_hash = hash_proof_node::<H>(step.kind, &new_fields, &step.unknown, cfg)?;
    Ok((old_hash, new_hash))
}

fn reconstruct_collection_step<D: Clone>(
    step: &PathStep,
    siblings: &CollectionSiblings<D>,
    val: Option<ProofValue<D>>,
) -> Result<Option<ProofValue<D>>, RuleError> {
    match (&step.subscript, siblings) {
        (Some(Subscript::Index(idx)), CollectionSiblings::Repeated { prefix, suffix }) => {
            if prefix.len() != *idx {
                return Err(RuleError::WitnessMismatch);
            }
            let mut vec =
                Vec::with_capacity(prefix.len() + usize::from(val.is_some()) + suffix.len());
            vec.extend(prefix.iter().cloned());
            if let Some(v) = val {
                vec.push(v);
            }
            vec.extend(suffix.iter().cloned());
            if vec.is_empty() {
                Ok(None)
            } else {
                Ok(Some(ProofValue::Repeated(vec)))
            }
        }
        (Some(Subscript::Key(k)), CollectionSiblings::Map { entries }) => {
            if entries.contains_key(k) {
                return Err(RuleError::WitnessMismatch);
            }
            let mut map = entries.clone();
            if let Some(v) = val {
                map.insert(k.clone(), v);
            }
            if !has_uniform_map_keys(&map) {
                return Err(RuleError::NonUniformMapKeyType);
            }
            if map.is_empty() {
                Ok(None)
            } else {
                Ok(Some(ProofValue::Map(map)))
            }
        }
        _ => Err(RuleError::WitnessMismatch),
    }
}

/// Verify a batched [`WitnessNode`] against `old_root` (SHA-256) and compute the new root.
pub fn verify_and_update_batch_sha256(
    old_root: TreeHash,
    witness: &WitnessNode<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Result<TreeHash, RuleError> {
    if old_root.algorithm_id() != AlgorithmId::SHA256 {
        return Err(RuleError::InvalidAlgorithmId(
            old_root.algorithm_id().as_u8(),
        ));
    }
    verify_and_update_batch_tree(old_root, witness, cfg)
}

/// Verify a batched [`WitnessNode`] against `old_root` (SHA-256, BLAKE3, or Keccak-256, selected
/// by `old_root.algorithm_id()`) and compute the new root.
pub fn verify_and_update_batch_tree(
    old_root: TreeHash,
    witness: &WitnessNode<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Result<TreeHash, RuleError> {
    let alg = old_root.algorithm_id();
    let old_root_bytes = *old_root.as_bytes();
    let converted = try_convert_witness_node_for(witness, alg)?;
    let next = match alg {
        AlgorithmId::SHA256 => {
            verify_and_update_batch::<Sha256Hasher>(old_root_bytes, &converted, cfg)?
        }
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => {
            verify_and_update_batch::<Blake3Hasher>(old_root_bytes, &converted, cfg)?
        }
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => {
            verify_and_update_batch::<Keccak256Hasher>(old_root_bytes, &converted, cfg)?
        }
        _ => return Err(RuleError::InvalidAlgorithmId(alg.as_u8())),
    };
    Ok(TreeHash::with_algorithm_id(alg, next))
}

/// Verify a batched [`WitnessNode`] against `old_root` under `H` and compute the new root.
pub fn verify_and_update_batch<H: RuleHasher>(
    old_root: H::Digest,
    witness: &WitnessNode<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> Result<H::Digest, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    let (computed_old, computed_new) = eval_witness_node::<H>(witness, cfg)?;
    if computed_old != old_root {
        return Err(RuleError::WitnessMismatch);
    }
    Ok(computed_new)
}

fn eval_witness_node<H: RuleHasher>(
    node: &WitnessNode<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> Result<(H::Digest, H::Digest), RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    let mut old_fields = node.untouched_fields.clone();
    let mut new_fields = node.untouched_fields.clone();

    for (&field_number, edit) in &node.edited_fields {
        if field_number == 0 || node.untouched_fields.contains_key(&field_number) {
            return Err(RuleError::WitnessMismatch);
        }
        match edit {
            WitnessFieldEdit::Leaf { old, new } => {
                if let Some(v) = old {
                    old_fields.insert(field_number, v.clone());
                }
                if let Some(v) = new
                    && !v.is_empty_collection()
                {
                    new_fields.insert(field_number, v.clone());
                }
            }
            WitnessFieldEdit::Descend(child) => {
                let (oh, nh) = eval_witness_node::<H>(child, cfg)?;
                old_fields.insert(field_number, ProofValue::MessageDigest(oh));
                new_fields.insert(field_number, ProofValue::MessageDigest(nh));
            }
            WitnessFieldEdit::Repeated {
                old_len,
                untouched,
                edits,
            } => {
                let mut old_slots: Vec<Option<ProofValue<H::Digest>>> = vec![None; *old_len];
                for (&idx, v) in untouched {
                    if idx >= *old_len || old_slots[idx].is_some() {
                        return Err(RuleError::WitnessMismatch);
                    }
                    old_slots[idx] = Some(v.clone());
                }
                let mut new_slots: Vec<Option<ProofValue<H::Digest>>> = old_slots.clone();
                let mut inserts_after: BTreeMap<Option<usize>, Vec<ProofValue<H::Digest>>> =
                    BTreeMap::new();

                for ed in edits {
                    match ed {
                        WitnessElementEdit::Replace { index, old, new } => {
                            if *index >= *old_len
                                || old_slots[*index].is_some()
                                || untouched.contains_key(index)
                            {
                                return Err(RuleError::WitnessMismatch);
                            }
                            old_slots[*index] = Some(old.clone());
                            new_slots[*index] = Some(new.clone());
                        }
                        WitnessElementEdit::Descend { index, node: sub } => {
                            if *index >= *old_len
                                || old_slots[*index].is_some()
                                || untouched.contains_key(index)
                            {
                                return Err(RuleError::WitnessMismatch);
                            }
                            let (oh, nh) = eval_witness_node::<H>(sub, cfg)?;
                            old_slots[*index] = Some(ProofValue::MessageDigest(oh));
                            new_slots[*index] = Some(ProofValue::MessageDigest(nh));
                        }
                        WitnessElementEdit::Remove { index, old } => {
                            if *index >= *old_len
                                || old_slots[*index].is_some()
                                || untouched.contains_key(index)
                            {
                                return Err(RuleError::WitnessMismatch);
                            }
                            old_slots[*index] = Some(old.clone());
                            new_slots[*index] = None;
                        }
                        WitnessElementEdit::InsertAfter { after_index, new } => {
                            if let Some(idx) = after_index
                                && *idx >= *old_len
                            {
                                return Err(RuleError::WitnessMismatch);
                            }
                            inserts_after
                                .entry(*after_index)
                                .or_default()
                                .push(new.clone());
                        }
                    }
                }

                let mut old_vec = Vec::with_capacity(*old_len);
                for slot in old_slots {
                    old_vec.push(slot.ok_or(RuleError::WitnessMismatch)?);
                }
                if !old_vec.is_empty() {
                    old_fields.insert(field_number, ProofValue::Repeated(old_vec));
                }

                let mut new_vec = Vec::new();
                if let Some(front) = inserts_after.remove(&None) {
                    new_vec.extend(front);
                }
                for (idx, slot) in new_slots.into_iter().enumerate() {
                    if let Some(v) = slot {
                        new_vec.push(v);
                    }
                    if let Some(after) = inserts_after.remove(&Some(idx)) {
                        new_vec.extend(after);
                    }
                }
                if !new_vec.is_empty() {
                    new_fields.insert(field_number, ProofValue::Repeated(new_vec));
                }
            }
            WitnessFieldEdit::Map { untouched, edits } => {
                let mut old_map = untouched.clone();
                let mut new_map = untouched.clone();
                for (k, ed) in edits {
                    if untouched.contains_key(k) {
                        return Err(RuleError::WitnessMismatch);
                    }
                    match ed {
                        WitnessMapEdit::Insert { new } => {
                            new_map.insert(k.clone(), new.clone());
                        }
                        WitnessMapEdit::Replace { old, new } => {
                            old_map.insert(k.clone(), old.clone());
                            new_map.insert(k.clone(), new.clone());
                        }
                        WitnessMapEdit::Descend(sub) => {
                            let (oh, nh) = eval_witness_node::<H>(sub, cfg)?;
                            old_map.insert(k.clone(), ProofValue::MessageDigest(oh));
                            new_map.insert(k.clone(), ProofValue::MessageDigest(nh));
                        }
                        WitnessMapEdit::Remove { old } => {
                            old_map.insert(k.clone(), old.clone());
                        }
                    }
                }
                if !has_uniform_map_keys(&old_map) || !has_uniform_map_keys(&new_map) {
                    return Err(RuleError::NonUniformMapKeyType);
                }
                if !old_map.is_empty() {
                    old_fields.insert(field_number, ProofValue::Map(old_map));
                }
                if !new_map.is_empty() {
                    new_fields.insert(field_number, ProofValue::Map(new_map));
                }
            }
            WitnessFieldEdit::MapCollection { updates } => {
                if updates.is_empty() {
                    return Err(RuleError::WitnessMismatch);
                }
                let first = &updates[0];
                let mut cur_len = first.old_len;
                let mut cur_inner = first.old_inner_root;
                let mut cur_root =
                    crate::chunk::hash_map_radix16_root_with::<H>(cur_len, cur_inner)?;
                if cur_len > 0 {
                    old_fields.insert(
                        field_number,
                        ProofValue::MapCollection {
                            len: cur_len,
                            digest: cur_root,
                        },
                    );
                }
                for u in updates {
                    if u.old_len != cur_len || u.old_inner_root != cur_inner {
                        return Err(RuleError::WitnessMismatch);
                    }
                    let (next_root, next_inner, next_len) =
                        verify_and_update_radix16_v1_with::<H>(cur_root, u, cfg)?;
                    cur_root = next_root;
                    cur_inner = next_inner;
                    cur_len = next_len;
                }
                if cur_len > 0 {
                    new_fields.insert(
                        field_number,
                        ProofValue::MapCollection {
                            len: cur_len,
                            digest: cur_root,
                        },
                    );
                }
            }
        }
    }

    let old_hash = hash_proof_node::<H>(node.kind, &old_fields, &node.unknown, cfg)?;
    let new_hash = hash_proof_node::<H>(node.kind, &new_fields, &node.unknown, cfg)?;
    Ok((old_hash, new_hash))
}

/// Verify and apply a provisional single-key `MerkleMap` update witness.
pub fn verify_and_update_keyed_map_sha256(
    old_root: TreeHash,
    witness: &KeyedMapUpdateWitness<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Result<TreeHash, RuleError> {
    let old_root_bytes = sha256_bytes(old_root)?;
    let converted = try_convert_km_update_for(witness, AlgorithmId::SHA256)?;
    let next = verify_and_update_keyed_map::<Sha256Hasher>(old_root_bytes, &converted, cfg)?;
    Ok(TreeHash::sha256(next))
}

/// Verify and apply a provisional single-key `MerkleMap` update witness under `H`.
pub fn verify_and_update_keyed_map<H: RuleHasher>(
    old_root: H::Digest,
    witness: &KeyedMapUpdateWitness<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> Result<H::Digest, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    let (new_root, _, _) = verify_and_update_keyed_map_inner::<H>(old_root, witness, cfg, false)?;
    Ok(new_root)
}

/// Verify and apply a `PARC3` v2 `Radix16V1` single-key `MerkleMap` update witness under any
/// [`RuleHasher`] `H`, returning `(new_promoted_root, new_inner_root, new_len)`.
///
/// Uses fixed SHA-256 routing (`MapScheme::Radix16V1`, accelerated via `H` when `H` is SHA-256)
/// and binds the dedicated `protoarc:v3:map:radix16:v1` root domain.
#[allow(clippy::type_complexity)]
pub fn verify_and_update_radix16_v1_with<H: RuleHasher>(
    old_root: H::Digest,
    witness: &KeyedMapUpdateWitness<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> Result<(H::Digest, Option<H::Digest>, usize), RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    verify_and_update_keyed_map_inner::<H>(old_root, witness, cfg, true)
}

/// Verify and apply a `PARC3` v2 `Radix16V1` single-key `MerkleMap` update witness (SHA-256,
/// BLAKE3, or Keccak-256, selected by `old_root.algorithm_id()`).
pub fn verify_and_update_radix16_v1(
    old_root: TreeHash,
    witness: &KeyedMapUpdateWitness<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Result<(TreeHash, Option<TreeHash>, usize), RuleError> {
    let alg = old_root.algorithm_id();
    let old_bytes = *old_root.as_bytes();
    let converted = try_convert_km_update_for(witness, alg)?;
    let (nr, ni, nl) = match alg {
        AlgorithmId::SHA256 => {
            verify_and_update_radix16_v1_with::<Sha256Hasher>(old_bytes, &converted, cfg)?
        }
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => {
            verify_and_update_radix16_v1_with::<Blake3Hasher>(old_bytes, &converted, cfg)?
        }
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => {
            verify_and_update_radix16_v1_with::<Keccak256Hasher>(old_bytes, &converted, cfg)?
        }
        _ => return Err(RuleError::InvalidAlgorithmId(alg.as_u8())),
    };
    Ok((
        TreeHash::with_algorithm_id(alg, nr),
        ni.map(|d| TreeHash::with_algorithm_id(alg, d)),
        nl,
    ))
}

#[allow(clippy::type_complexity)]
fn verify_and_update_keyed_map_inner<H: RuleHasher>(
    old_root: H::Digest,
    witness: &KeyedMapUpdateWitness<H::Digest>,
    cfg: &ChunkTreeConfig,
    radix16_v1_domain: bool,
) -> Result<(H::Digest, Option<H::Digest>, usize), RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if witness.sibling_entries.contains_key(&witness.key) {
        return Err(RuleError::WitnessMismatch);
    }

    let expected_old_root = if radix16_v1_domain {
        crate::chunk::hash_map_radix16_root_with::<H>(witness.old_len, witness.old_inner_root)?
    } else {
        hash_collection_root_with::<H>(witness.old_len, witness.old_inner_root)?
    };
    if expected_old_root != old_root {
        return Err(RuleError::WitnessMismatch);
    }

    let valid_steps = if radix16_v1_domain {
        let rk = radix16_v1_routing_digest::<H>(&witness.key);
        validate_km_steps(&rk, &witness.steps)
    } else {
        let rk = keyed_map_radix::<H>(&witness.key);
        validate_km_steps(rk.as_ref(), &witness.steps)
    };
    if !valid_steps {
        return Err(RuleError::WitnessMismatch);
    }

    // Verify old state matches witness.old_inner_root when non-empty.
    if witness.old_len > 0 {
        let old_inner = witness.old_inner_root.ok_or(RuleError::WitnessMismatch)?;
        let mut old_entries = witness.sibling_entries.clone();
        if let Some(ref ov) = witness.old_value {
            old_entries.insert(witness.key.clone(), ov.clone());
        }
        let computed_old_inner = if old_entries.is_empty() {
            // Absent key hitting an empty slot at the deepest step.
            let (last, parent_steps) = witness
                .steps
                .split_last()
                .ok_or(RuleError::WitnessMismatch)?;
            if last.sibling_slots.is_empty() {
                return Err(RuleError::WitnessMismatch);
            }
            let slot_hash = hash_proof_node::<H>(NodeKind::Bucket, &last.sibling_slots, &[], cfg)?;
            walk_km_steps_up::<H>(slot_hash, parent_steps, cfg).ok_or(RuleError::WitnessMismatch)?
        } else {
            let mut leaf_fields = BTreeMap::new();
            leaf_fields.insert(1u32, ProofValue::Map(old_entries));
            let leaf_hash = hash_proof_node::<H>(NodeKind::Bucket, &leaf_fields, &[], cfg)?;
            walk_km_steps_up::<H>(leaf_hash, &witness.steps, cfg)
                .ok_or(RuleError::WitnessMismatch)?
        };
        if computed_old_inner != old_inner {
            return Err(RuleError::WitnessMismatch);
        }
    } else if witness.old_value.is_some()
        || !witness.sibling_entries.is_empty()
        || !witness.steps.is_empty()
    {
        return Err(RuleError::WitnessMismatch);
    }

    let new_len = match (&witness.old_value, &witness.new_value) {
        (None, Some(_)) => witness.old_len + 1,
        (Some(_), None) => witness
            .old_len
            .checked_sub(1)
            .ok_or(RuleError::WitnessMismatch)?,
        (Some(_), Some(_)) => witness.old_len,
        (None, None) => witness.old_len,
    };

    #[allow(clippy::type_complexity)]
    let finish = |inner: Option<H::Digest>,
                  len: usize|
     -> Result<(H::Digest, Option<H::Digest>, usize), RuleError> {
        let root = if radix16_v1_domain {
            crate::chunk::hash_map_radix16_root_with::<H>(len, inner)?
        } else {
            hash_collection_root_with::<H>(len, inner)?
        };
        Ok((root, inner, len))
    };

    if new_len == 0 {
        if witness.sibling_proof.is_some() {
            return Err(RuleError::WitnessMismatch);
        }
        return finish(None, 0);
    }

    if witness.old_value.is_none() && witness.new_value.is_none() {
        if witness.sibling_proof.is_some() {
            return Err(RuleError::WitnessMismatch);
        }
        return finish(witness.old_inner_root, new_len);
    }

    // Build the updated leaf / collapsed radix path for `new_entries`.
    let mut new_entries = witness.sibling_entries.clone();
    if let Some(ref nv) = witness.new_value {
        new_entries.insert(witness.key.clone(), nv.clone());
    }
    if !has_uniform_map_keys(&new_entries) {
        return Err(RuleError::NonUniformMapKeyType);
    }

    let is_leaf_emptying_removal =
        witness.old_value.is_some() && witness.new_value.is_none() && new_entries.is_empty();
    let needs_sole_sibling_proof = is_leaf_emptying_removal
        && witness
            .steps
            .last()
            .is_some_and(|last| last.sibling_slots.len() == 1);
    if witness.sibling_proof.is_some() != needs_sole_sibling_proof {
        return Err(RuleError::WitnessMismatch);
    }

    let new_inner = build_km_subtree_from_entries::<H>(
        &witness.key,
        &new_entries,
        &witness.steps,
        witness.sibling_proof.as_ref(),
        new_len,
        cfg,
        radix16_v1_domain,
    )?;
    finish(Some(new_inner), new_len)
}

fn build_km_subtree_from_entries<H: RuleHasher>(
    key: &MapKey,
    entries: &BTreeMap<MapKey, ProofValue<H::Digest>>,
    steps: &[KeyedMapStep<H::Digest>],
    sibling_proof: Option<&KeyedMapSiblingProof<H::Digest>>,
    new_len: usize,
    cfg: &ChunkTreeConfig,
    radix16_v1_domain: bool,
) -> Result<H::Digest, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if entries.is_empty() {
        // Removing the sole entry at a leaf under an internal node: authenticate sole sibling
        // via `sibling_proof` (collapsing `SingleLeaf`, preserving `InternalSlots`/`MultiLeaf`).
        let Some((last, parent_steps)) = steps.split_last() else {
            return Err(RuleError::WitnessMismatch);
        };
        if last.sibling_slots.is_empty() {
            return Err(RuleError::WitnessMismatch);
        }
        if let Some(proof) = sibling_proof {
            if last.sibling_slots.len() != 1 {
                return Err(RuleError::WitnessMismatch);
            }
            let (&sib_slot, sib_slot_val) = last
                .sibling_slots
                .iter()
                .next()
                .ok_or(RuleError::WitnessMismatch)?;
            let sib_nib = u8::try_from(sib_slot.checked_sub(2).ok_or(RuleError::WitnessMismatch)?)
                .map_err(|_| RuleError::WitnessMismatch)?;
            if sib_nib >= 16 {
                return Err(RuleError::WitnessMismatch);
            }

            let check_sib_key_path = |sib_key: &MapKey| -> Result<(), RuleError> {
                if radix16_v1_domain {
                    let sib_rk = radix16_v1_routing_digest::<H>(sib_key);
                    for (d, st) in parent_steps.iter().enumerate() {
                        if nibble_at(&sib_rk, d) != Some(st.nibble) {
                            return Err(RuleError::WitnessMismatch);
                        }
                    }
                    if nibble_at(&sib_rk, parent_steps.len()) != Some(sib_nib) {
                        return Err(RuleError::WitnessMismatch);
                    }
                } else {
                    let sib_rk = keyed_map_radix::<H>(sib_key);
                    for (d, st) in parent_steps.iter().enumerate() {
                        if nibble_at(sib_rk.as_ref(), d) != Some(st.nibble) {
                            return Err(RuleError::WitnessMismatch);
                        }
                    }
                    if nibble_at(sib_rk.as_ref(), parent_steps.len()) != Some(sib_nib) {
                        return Err(RuleError::WitnessMismatch);
                    }
                }
                Ok(())
            };

            match proof {
                KeyedMapSiblingProof::SingleLeaf(sib_entries) => {
                    if sib_entries.len() != 1
                        || sib_entries.contains_key(key)
                        || !has_uniform_map_keys(sib_entries)
                    {
                        return Err(RuleError::WitnessMismatch);
                    }
                    let sib_key = sib_entries
                        .keys()
                        .next()
                        .ok_or(RuleError::WitnessMismatch)?;
                    check_sib_key_path(sib_key)?;

                    let mut sib_leaf_fields = BTreeMap::new();
                    sib_leaf_fields.insert(1u32, ProofValue::Map(sib_entries.clone()));
                    let sib_leaf_hash =
                        hash_proof_node::<H>(NodeKind::Bucket, &sib_leaf_fields, &[], cfg)?;
                    if *sib_slot_val != ProofValue::MessageDigest(sib_leaf_hash) {
                        return Err(RuleError::WitnessMismatch);
                    }

                    // Collapse `last` and any ancestor chain that only had this single child.
                    let collapse_end = parent_steps
                        .iter()
                        .rposition(|s| !s.sibling_slots.is_empty())
                        .map_or(0, |i| i + 1);
                    if (new_len == 1) != (collapse_end == 0) {
                        return Err(RuleError::WitnessMismatch);
                    }
                    return walk_km_steps_up::<H>(
                        sib_leaf_hash,
                        &parent_steps[..collapse_end],
                        cfg,
                    )
                    .ok_or(RuleError::WitnessMismatch);
                }
                KeyedMapSiblingProof::InternalSlots(slots) => {
                    if steps.len() >= 64
                        || new_len < 2
                        || slots.is_empty()
                        || slots.len() > 16
                        || !slots.keys().all(|&s| (2..=17).contains(&s))
                    {
                        return Err(RuleError::WitnessMismatch);
                    }
                    let mut sib_fields = BTreeMap::new();
                    for (&s, &d) in slots {
                        sib_fields.insert(s, ProofValue::MessageDigest(d));
                    }
                    let sib_hash = hash_proof_node::<H>(NodeKind::Bucket, &sib_fields, &[], cfg)?;
                    if *sib_slot_val != ProofValue::MessageDigest(sib_hash) {
                        return Err(RuleError::WitnessMismatch);
                    }
                    let cur =
                        hash_proof_node::<H>(NodeKind::Bucket, &last.sibling_slots, &[], cfg)?;
                    return walk_km_steps_up::<H>(cur, parent_steps, cfg)
                        .ok_or(RuleError::WitnessMismatch);
                }
                KeyedMapSiblingProof::MultiLeaf(sib_entries) => {
                    if steps.len() != 64
                        || new_len < 2
                        || sib_entries.len() < 2
                        || sib_entries.contains_key(key)
                        || !has_uniform_map_keys(sib_entries)
                    {
                        return Err(RuleError::WitnessMismatch);
                    }
                    for sib_key in sib_entries.keys() {
                        check_sib_key_path(sib_key)?;
                    }
                    let mut sib_leaf_fields = BTreeMap::new();
                    sib_leaf_fields.insert(1u32, ProofValue::Map(sib_entries.clone()));
                    let sib_leaf_hash =
                        hash_proof_node::<H>(NodeKind::Bucket, &sib_leaf_fields, &[], cfg)?;
                    if *sib_slot_val != ProofValue::MessageDigest(sib_leaf_hash) {
                        return Err(RuleError::WitnessMismatch);
                    }
                    let cur =
                        hash_proof_node::<H>(NodeKind::Bucket, &last.sibling_slots, &[], cfg)?;
                    return walk_km_steps_up::<H>(cur, parent_steps, cfg)
                        .ok_or(RuleError::WitnessMismatch);
                }
            }
        }

        if last.sibling_slots.len() == 1 || new_len < 2 {
            return Err(RuleError::WitnessMismatch);
        }
        let cur = hash_proof_node::<H>(NodeKind::Bucket, &last.sibling_slots, &[], cfg)?;
        return walk_km_steps_up::<H>(cur, parent_steps, cfg).ok_or(RuleError::WitnessMismatch);
    }

    let sub_hash = hash_km_entries_at_depth::<H>(entries, steps.len(), cfg, radix16_v1_domain)?;
    if entries.len() == 1 {
        let collapse_end = steps
            .iter()
            .rposition(|s| !s.sibling_slots.is_empty())
            .map_or(0, |i| i + 1);
        return walk_km_steps_up::<H>(sub_hash, &steps[..collapse_end], cfg)
            .ok_or(RuleError::WitnessMismatch);
    }
    walk_km_steps_up::<H>(sub_hash, steps, cfg).ok_or(RuleError::WitnessMismatch)
}

fn hash_km_entries_at_depth<H: RuleHasher>(
    entries: &BTreeMap<MapKey, ProofValue<H::Digest>>,
    depth: usize,
    cfg: &ChunkTreeConfig,
    radix16_v1_domain: bool,
) -> Result<H::Digest, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if entries.len() <= 1 || depth >= 64 {
        let mut leaf_fields = BTreeMap::new();
        leaf_fields.insert(1u32, ProofValue::Map(entries.clone()));
        return hash_proof_node::<H>(NodeKind::Bucket, &leaf_fields, &[], cfg);
    }
    let mut buckets: BTreeMap<u8, BTreeMap<MapKey, ProofValue<H::Digest>>> = BTreeMap::new();
    for (k, v) in entries {
        let nib = if radix16_v1_domain {
            let rk = radix16_v1_routing_digest::<H>(k);
            nibble_at(&rk, depth).ok_or(RuleError::WitnessMismatch)?
        } else {
            let rk = keyed_map_radix::<H>(k);
            nibble_at(rk.as_ref(), depth).ok_or(RuleError::WitnessMismatch)?
        };
        buckets.entry(nib).or_default().insert(k.clone(), v.clone());
    }
    let mut slots = BTreeMap::new();
    for (nib, sub) in buckets {
        let child_hash = hash_km_entries_at_depth::<H>(&sub, depth + 1, cfg, radix16_v1_domain)?;
        slots.insert(u32::from(nib) + 2, ProofValue::MessageDigest(child_hash));
    }
    hash_proof_node::<H>(NodeKind::Bucket, &slots, &[], cfg)
}

// ── TreeHash -> [u8; 32] conversion helpers for SHA-256 wrappers ───────────

#[inline]
fn sha256_bytes(h: TreeHash) -> Result<[u8; 32], RuleError> {
    tree_bytes(h, AlgorithmId::SHA256)
}

#[inline]
fn tree_bytes(h: TreeHash, alg: AlgorithmId) -> Result<[u8; 32], RuleError> {
    if h.algorithm_id() != alg {
        return Err(RuleError::InvalidAlgorithmId(h.algorithm_id().as_u8()));
    }
    Ok(*h.as_bytes())
}

fn try_convert_proof_value(v: &ProofValue<TreeHash>) -> Result<ProofValue<[u8; 32]>, RuleError> {
    try_convert_proof_value_for(v, AlgorithmId::SHA256)
}

fn try_convert_proof_value_for(
    v: &ProofValue<TreeHash>,
    alg: AlgorithmId,
) -> Result<ProofValue<[u8; 32]>, RuleError> {
    let conv = |v: &ProofValue<TreeHash>| try_convert_proof_value_for(v, alg);
    match v {
        ProofValue::Scalar(s) => Ok(ProofValue::Scalar(*s)),
        ProofValue::BytesInline(b) => Ok(ProofValue::BytesInline(b.clone())),
        ProofValue::StringInline(s) => Ok(ProofValue::StringInline(s.clone())),
        ProofValue::MessageDigest(d) => Ok(ProofValue::MessageDigest(tree_bytes(*d, alg)?)),
        ProofValue::Stub { kind, digest } => Ok(ProofValue::Stub {
            kind: *kind,
            digest: tree_bytes(*digest, alg)?,
        }),
        ProofValue::Repeated(items) => Ok(ProofValue::Repeated(
            items.iter().map(conv).collect::<Result<Vec<_>, _>>()?,
        )),
        ProofValue::Map(entries) => Ok(ProofValue::Map(
            entries
                .iter()
                .map(|(k, v)| Ok((k.clone(), conv(v)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
        )),
        ProofValue::Collection { len, digest } => Ok(ProofValue::Collection {
            len: *len,
            digest: tree_bytes(*digest, alg)?,
        }),
        ProofValue::MapCollection { len, digest } => Ok(ProofValue::MapCollection {
            len: *len,
            digest: tree_bytes(*digest, alg)?,
        }),
    }
}

fn try_convert_digests_for(ds: &[TreeHash], alg: AlgorithmId) -> Result<Vec<[u8; 32]>, RuleError> {
    ds.iter().map(|d| tree_bytes(*d, alg)).collect()
}

fn try_convert_proof_step(s: &ProofStep<TreeHash>) -> Result<ProofStep<[u8; 32]>, RuleError> {
    try_convert_proof_step_for(s, AlgorithmId::SHA256)
}

fn try_convert_proof_step_for(
    s: &ProofStep<TreeHash>,
    alg: AlgorithmId,
) -> Result<ProofStep<[u8; 32]>, RuleError> {
    let conv = |v: &ProofValue<TreeHash>| try_convert_proof_value_for(v, alg);
    let conv_all = |vs: &[ProofValue<TreeHash>]| vs.iter().map(conv).collect::<Result<Vec<_>, _>>();
    Ok(ProofStep {
        kind: s.kind,
        step: s.step.clone(),
        sibling_fields: s
            .sibling_fields
            .iter()
            .map(|(k, v)| Ok((*k, conv(v)?)))
            .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
        collection_siblings: match &s.collection_siblings {
            CollectionSiblings::None => CollectionSiblings::None,
            CollectionSiblings::Repeated { prefix, suffix } => CollectionSiblings::Repeated {
                prefix: conv_all(prefix)?,
                suffix: conv_all(suffix)?,
            },
            CollectionSiblings::Map { entries } => CollectionSiblings::Map {
                entries: entries
                    .iter()
                    .map(|(k, v)| Ok((k.clone(), conv(v)?)))
                    .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
            },
            CollectionSiblings::MapEntries { before, after } => CollectionSiblings::MapEntries {
                before: try_convert_digests_for(before, alg)?,
                after: try_convert_digests_for(after, alg)?,
            },
            CollectionSiblings::Collection(path) => {
                CollectionSiblings::Collection(CollectionPath {
                    kind: path.kind,
                    len: path.len,
                    chunk_before: conv_all(&path.chunk_before)?,
                    chunk_after: conv_all(&path.chunk_after)?,
                    levels: path
                        .levels
                        .iter()
                        .map(|l| {
                            Ok(CollectionLevel {
                                left: try_convert_digests_for(&l.left, alg)?,
                                right: try_convert_digests_for(&l.right, alg)?,
                            })
                        })
                        .collect::<Result<Vec<_>, RuleError>>()?,
                })
            }
            CollectionSiblings::MapCollection(km_path) => {
                CollectionSiblings::MapCollection(KeyedMapPath {
                    len: km_path.len,
                    sibling_entries: km_path
                        .sibling_entries
                        .iter()
                        .map(|(k, v)| Ok((k.clone(), conv(v)?)))
                        .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
                    steps: km_path
                        .steps
                        .iter()
                        .map(|st| try_convert_km_step_for(st, alg))
                        .collect::<Result<Vec<_>, RuleError>>()?,
                })
            }
        },
        unknown: s.unknown.clone(),
    })
}

fn try_convert_km_step(s: &KeyedMapStep<TreeHash>) -> Result<KeyedMapStep<[u8; 32]>, RuleError> {
    try_convert_km_step_for(s, AlgorithmId::SHA256)
}

fn try_convert_km_step_for(
    s: &KeyedMapStep<TreeHash>,
    alg: AlgorithmId,
) -> Result<KeyedMapStep<[u8; 32]>, RuleError> {
    Ok(KeyedMapStep {
        nibble: s.nibble,
        sibling_slots: s
            .sibling_slots
            .iter()
            .map(|(k, v)| Ok((*k, try_convert_proof_value_for(v, alg)?)))
            .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
    })
}

fn try_convert_km_absence_for(
    proof: &KeyedMapAbsenceProof<TreeHash>,
    alg: AlgorithmId,
) -> Result<KeyedMapAbsenceProof<[u8; 32]>, RuleError> {
    match proof {
        KeyedMapAbsenceProof::Empty => Ok(KeyedMapAbsenceProof::Empty),
        KeyedMapAbsenceProof::EmptySlot {
            key,
            steps,
            len,
            inner_root,
        } => Ok(KeyedMapAbsenceProof::EmptySlot {
            key: key.clone(),
            steps: steps
                .iter()
                .map(|s| try_convert_km_step_for(s, alg))
                .collect::<Result<Vec<_>, _>>()?,
            len: *len,
            inner_root: tree_bytes(*inner_root, alg)?,
        }),
        KeyedMapAbsenceProof::LeafMismatch {
            key,
            leaf_entries,
            steps,
            len,
            inner_root,
        } => Ok(KeyedMapAbsenceProof::LeafMismatch {
            key: key.clone(),
            leaf_entries: leaf_entries
                .iter()
                .map(|(k, v)| Ok((k.clone(), try_convert_proof_value_for(v, alg)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
            steps: steps
                .iter()
                .map(|s| try_convert_km_step_for(s, alg))
                .collect::<Result<Vec<_>, _>>()?,
            len: *len,
            inner_root: tree_bytes(*inner_root, alg)?,
        }),
    }
}

fn try_convert_byte_range_proof_for(
    proof: &ByteRangeProof<TreeHash>,
    alg: AlgorithmId,
) -> Result<ByteRangeProof<[u8; 32]>, RuleError> {
    Ok(ByteRangeProof {
        is_string: proof.is_string,
        total_len: proof.total_len,
        requested: proof.requested,
        opened: proof.opened,
        inline: proof.inline,
        chunks: proof.chunks.clone(),
        levels: proof
            .levels
            .iter()
            .map(|l| {
                Ok(ChunkLevelSiblings {
                    left: try_convert_digests_for(&l.left, alg)?,
                    right: try_convert_digests_for(&l.right, alg)?,
                })
            })
            .collect::<Result<Vec<_>, RuleError>>()?,
    })
}

pub(crate) fn try_convert_field_proof_for(
    p: &FieldProof<TreeHash>,
    alg: AlgorithmId,
) -> Result<FieldProof<[u8; 32]>, RuleError> {
    Ok(FieldProof {
        path: p.path.clone(),
        value: try_convert_proof_value_for(&p.value, alg)?,
        steps: p
            .steps
            .iter()
            .map(|s| try_convert_proof_step_for(s, alg))
            .collect::<Result<Vec<_>, _>>()?,
    })
}

pub(crate) fn try_convert_map_field_absence_for(
    p: &MapFieldAbsenceProof<TreeHash>,
    alg: AlgorithmId,
) -> Result<MapFieldAbsenceProof<[u8; 32]>, RuleError> {
    match p {
        MapFieldAbsenceProof::FieldAbsent {
            parent_path,
            field_number,
            sibling_fields,
            unknown,
            parent_steps,
        } => Ok(MapFieldAbsenceProof::FieldAbsent {
            parent_path: parent_path.clone(),
            field_number: *field_number,
            sibling_fields: sibling_fields
                .iter()
                .map(|(k, v)| Ok((*k, try_convert_proof_value_for(v, alg)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
            unknown: unknown.clone(),
            parent_steps: parent_steps
                .iter()
                .map(|s| try_convert_proof_step_for(s, alg))
                .collect::<Result<Vec<_>, _>>()?,
        }),
        MapFieldAbsenceProof::EntryAbsent {
            path_to_map,
            target_key,
            entries,
            steps,
        } => Ok(MapFieldAbsenceProof::EntryAbsent {
            path_to_map: path_to_map.clone(),
            target_key: target_key.clone(),
            entries: entries
                .iter()
                .map(|(k, v)| Ok((k.clone(), try_convert_proof_value_for(v, alg)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
            steps: steps
                .iter()
                .map(|s| try_convert_proof_step_for(s, alg))
                .collect::<Result<Vec<_>, _>>()?,
        }),
        MapFieldAbsenceProof::MapCollectionAbsent {
            path_to_map,
            proof,
            steps,
        } => Ok(MapFieldAbsenceProof::MapCollectionAbsent {
            path_to_map: path_to_map.clone(),
            proof: try_convert_km_absence_for(proof, alg)?,
            steps: steps
                .iter()
                .map(|s| try_convert_proof_step_for(s, alg))
                .collect::<Result<Vec<_>, _>>()?,
        }),
    }
}

fn try_convert_km_sibling_proof_for(
    p: &KeyedMapSiblingProof<TreeHash>,
    alg: AlgorithmId,
) -> Result<KeyedMapSiblingProof<[u8; 32]>, RuleError> {
    match p {
        KeyedMapSiblingProof::SingleLeaf(m) => Ok(KeyedMapSiblingProof::SingleLeaf(
            m.iter()
                .map(|(k, v)| Ok((k.clone(), try_convert_proof_value_for(v, alg)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
        )),
        KeyedMapSiblingProof::InternalSlots(slots) => Ok(KeyedMapSiblingProof::InternalSlots(
            slots
                .iter()
                .map(|(&s, d)| Ok((s, tree_bytes(*d, alg)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
        )),
        KeyedMapSiblingProof::MultiLeaf(m) => Ok(KeyedMapSiblingProof::MultiLeaf(
            m.iter()
                .map(|(k, v)| Ok((k.clone(), try_convert_proof_value_for(v, alg)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
        )),
    }
}

pub(crate) fn try_convert_km_update_for(
    witness: &KeyedMapUpdateWitness<TreeHash>,
    alg: AlgorithmId,
) -> Result<KeyedMapUpdateWitness<[u8; 32]>, RuleError> {
    Ok(KeyedMapUpdateWitness {
        key: witness.key.clone(),
        old_value: witness
            .old_value
            .as_ref()
            .map(|v| try_convert_proof_value_for(v, alg))
            .transpose()?,
        new_value: witness
            .new_value
            .as_ref()
            .map(|v| try_convert_proof_value_for(v, alg))
            .transpose()?,
        sibling_entries: witness
            .sibling_entries
            .iter()
            .map(|(k, v)| Ok((k.clone(), try_convert_proof_value_for(v, alg)?)))
            .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
        steps: witness
            .steps
            .iter()
            .map(|s| try_convert_km_step_for(s, alg))
            .collect::<Result<Vec<_>, _>>()?,
        old_len: witness.old_len,
        old_inner_root: witness
            .old_inner_root
            .map(|d| tree_bytes(d, alg))
            .transpose()?,
        sibling_proof: witness
            .sibling_proof
            .as_ref()
            .map(|p| try_convert_km_sibling_proof_for(p, alg))
            .transpose()?,
    })
}

pub(crate) fn try_convert_witness_node_for(
    n: &WitnessNode<TreeHash>,
    alg: AlgorithmId,
) -> Result<WitnessNode<[u8; 32]>, RuleError> {
    Ok(WitnessNode {
        kind: n.kind,
        untouched_fields: n
            .untouched_fields
            .iter()
            .map(|(k, v)| Ok((*k, try_convert_proof_value_for(v, alg)?)))
            .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
        edited_fields: n
            .edited_fields
            .iter()
            .map(|(k, ed)| Ok((*k, try_convert_witness_field_edit_for(ed, alg)?)))
            .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
        unknown: n.unknown.clone(),
    })
}

fn try_convert_witness_field_edit_for(
    ed: &WitnessFieldEdit<TreeHash>,
    alg: AlgorithmId,
) -> Result<WitnessFieldEdit<[u8; 32]>, RuleError> {
    match ed {
        WitnessFieldEdit::Leaf { old, new } => Ok(WitnessFieldEdit::Leaf {
            old: old
                .as_ref()
                .map(|v| try_convert_proof_value_for(v, alg))
                .transpose()?,
            new: new
                .as_ref()
                .map(|v| try_convert_proof_value_for(v, alg))
                .transpose()?,
        }),
        WitnessFieldEdit::Descend(n) => Ok(WitnessFieldEdit::Descend(
            try_convert_witness_node_for(n, alg)?,
        )),
        WitnessFieldEdit::Repeated {
            old_len,
            untouched,
            edits,
        } => Ok(WitnessFieldEdit::Repeated {
            old_len: *old_len,
            untouched: untouched
                .iter()
                .map(|(k, v)| Ok((*k, try_convert_proof_value_for(v, alg)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
            edits: edits
                .iter()
                .map(|e| try_convert_witness_elem_edit_for(e, alg))
                .collect::<Result<Vec<_>, _>>()?,
        }),
        WitnessFieldEdit::Map { untouched, edits } => Ok(WitnessFieldEdit::Map {
            untouched: untouched
                .iter()
                .map(|(k, v)| Ok((k.clone(), try_convert_proof_value_for(v, alg)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
            edits: edits
                .iter()
                .map(|(k, v)| Ok((k.clone(), try_convert_witness_map_edit_for(v, alg)?)))
                .collect::<Result<BTreeMap<_, _>, RuleError>>()?,
        }),
        WitnessFieldEdit::MapCollection { updates } => Ok(WitnessFieldEdit::MapCollection {
            updates: updates
                .iter()
                .map(|u| try_convert_km_update_for(u, alg))
                .collect::<Result<Vec<_>, _>>()?,
        }),
    }
}

fn try_convert_witness_elem_edit_for(
    ed: &WitnessElementEdit<TreeHash>,
    alg: AlgorithmId,
) -> Result<WitnessElementEdit<[u8; 32]>, RuleError> {
    match ed {
        WitnessElementEdit::Replace { index, old, new } => Ok(WitnessElementEdit::Replace {
            index: *index,
            old: try_convert_proof_value_for(old, alg)?,
            new: try_convert_proof_value_for(new, alg)?,
        }),
        WitnessElementEdit::Descend { index, node } => Ok(WitnessElementEdit::Descend {
            index: *index,
            node: try_convert_witness_node_for(node, alg)?,
        }),
        WitnessElementEdit::Remove { index, old } => Ok(WitnessElementEdit::Remove {
            index: *index,
            old: try_convert_proof_value_for(old, alg)?,
        }),
        WitnessElementEdit::InsertAfter { after_index, new } => {
            Ok(WitnessElementEdit::InsertAfter {
                after_index: *after_index,
                new: try_convert_proof_value_for(new, alg)?,
            })
        }
    }
}

fn try_convert_witness_map_edit_for(
    ed: &WitnessMapEdit<TreeHash>,
    alg: AlgorithmId,
) -> Result<WitnessMapEdit<[u8; 32]>, RuleError> {
    match ed {
        WitnessMapEdit::Insert { new } => Ok(WitnessMapEdit::Insert {
            new: try_convert_proof_value_for(new, alg)?,
        }),
        WitnessMapEdit::Replace { old, new } => Ok(WitnessMapEdit::Replace {
            old: try_convert_proof_value_for(old, alg)?,
            new: try_convert_proof_value_for(new, alg)?,
        }),
        WitnessMapEdit::Descend(n) => Ok(WitnessMapEdit::Descend(try_convert_witness_node_for(
            n, alg,
        )?)),
        WitnessMapEdit::Remove { old } => Ok(WitnessMapEdit::Remove {
            old: try_convert_proof_value_for(old, alg)?,
        }),
    }
}
