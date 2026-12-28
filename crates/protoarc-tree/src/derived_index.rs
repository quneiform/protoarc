// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.8 declarative Cut-bound derived secondary indexes (`derived_index = 50403` /
//! `protoarc.cut.v1`).
//!
//! Maintains schema-declared secondary indexes (`CUMULATIVE_COUNT`, `WINDOWED_INTERVAL_SET`,
//! and `CONCEPT_GROUP_ROLLUP`) incrementally across Cuts as a canonical `PARC3` v2
//! (`MapScheme::Radix16V1`) [`ProtoArc`] directory bound into [`CutCommitment`].
//!
//! Supports `#![no_std]`-verifiable $O(\log_{16} C)$ indexed inclusion proofs, matched negative
//! proofs (`MapFieldAbsenceProof` — zero-count concept keys are strictly pruned), windowed
//! washout / lookback proofs (`CutWindowedWashoutProof` — opening only a 16- or 32-byte
//! bracketing slice when interval histories exceed `inline_bytes_threshold`), and sparse
//! Cut-to-Cut state + derived-index [`WitnessNode`] transitions.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bytes::Bytes;
use protoarc_rule::{
    ByteRange, CONCEPT_ENTRY_COUNT_FIELD, CONCEPT_ENTRY_INTERVALS_FIELD,
    CONCEPT_ENTRY_MAX_ORDINAL_FIELD, CONCEPT_ENTRY_MIN_ORDINAL_FIELD, ChunkTreeConfig,
    CutCommitment, CutTransitionWitness, CutWindowedWashoutProof, DERIVED_INDEX_DIR_FIELD,
    DERIVED_INDEX_ENTRIES_FIELD, FieldProof, HasherAlg, MapFieldAbsenceProof, MapKey, MapScheme,
    NodeKind, RedactionMode, Scalar, Sha256Alg, Subscript, TreeHash, WitnessNode,
    compute_cut_commitment, derived_index_count_path, derived_index_entries_map_path,
    derived_index_intervals_path,
};

use crate::digest::provisional_chunk_config;
use crate::merkle_collection::MerkleMap;
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode};
use crate::path::FieldPath;
use crate::proof::diff_nodes_to_witness;
use crate::sieve::{CutBoundDerivedIndex, DescriptorBinding, IndexDependencyBasis, SieveError};
use crate::value::FieldValue;

/// Domain-separation tag for computing deterministic `computation_digest` values over
/// [`DeclaredDerivedIndexSpec`] lists (`"protoarc.derived_index.spec.v1"`).
pub const TAG_DERIVED_INDEX_SPEC_V1: &[u8] = b"protoarc.derived_index.spec.v1";

/// Built-in declarative Cut-bound secondary index family (corresponding to
/// `protoarc.DerivedIndexKind` in `proto/protoarc/derived_index.proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeclaredDerivedIndexKind {
    /// Exact entry count per concept key; zero-count keys are pruned so absence is proven in
    /// $O(\log_{16} C)$ via [`MapFieldAbsenceProof`].
    CumulativeCount,
    /// Sorted, disjoint, coalesced `[start_ordinal, end_ordinal]` interval set per concept key,
    /// supporting $O(\log_{16} C + \log I)$ [`CutWindowedWashoutProof`] verification.
    WindowedIntervalSet,
    /// Concept-group rollup tracking total count and `[min_ordinal, max_ordinal]` bounds.
    ConceptGroupRollup,
}

impl DeclaredDerivedIndexKind {
    const fn tag_byte(self) -> u8 {
        match self {
            Self::CumulativeCount => 1,
            Self::WindowedIntervalSet => 2,
            Self::ConceptGroupRollup => 3,
        }
    }
}

/// Declarative specification of one Cut-bound derived secondary index over a `map<K, Message>`
/// or `repeated Message` collection field on the primary state schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredDerivedIndexSpec {
    /// Logical index name unique within the root message (e.g. `"meds_by_dmd"`).
    pub index_name: String,
    /// Numbered field path from the root message to the indexed `map<K, Message>` or
    /// `repeated Message` collection field.
    pub collection_path: FieldPath,
    /// Derived index family maintained across Cuts.
    pub kind: DeclaredDerivedIndexKind,
    /// Field number inside the collection element message supplying the concept key
    /// (`string` or integer scalar).
    pub key_field_number: u32,
    /// Optional field number inside the element message supplying the inclusive start ordinal.
    pub start_ordinal_field_number: Option<u32>,
    /// Optional field number inside the element message supplying the inclusive end ordinal
    /// (defaults to `start_ordinal_field_number` when `None`).
    pub end_ordinal_field_number: Option<u32>,
    /// Optional `protoarc.sieve` use-class plane name required to deliver this index.
    pub source_plane: Option<String>,
}

impl DeclaredDerivedIndexSpec {
    /// Construct a new [`DeclaredDerivedIndexSpec`].
    pub fn new(
        index_name: impl Into<String>,
        collection_path: FieldPath,
        kind: DeclaredDerivedIndexKind,
        key_field_number: u32,
    ) -> Self {
        Self {
            index_name: index_name.into(),
            collection_path,
            kind,
            key_field_number,
            start_ordinal_field_number: None,
            end_ordinal_field_number: None,
            source_plane: None,
        }
    }

    /// Attach start and optional end ordinal field numbers for [`DeclaredDerivedIndexKind::WindowedIntervalSet`]
    /// or [`DeclaredDerivedIndexKind::ConceptGroupRollup`].
    pub fn with_ordinal_fields(
        mut self,
        start_ordinal_field_number: u32,
        end_ordinal_field_number: Option<u32>,
    ) -> Self {
        self.start_ordinal_field_number = Some(start_ordinal_field_number);
        self.end_ordinal_field_number = end_ordinal_field_number;
        self
    }

    /// Bind this index to a named `protoarc.sieve` use-class plane.
    pub fn with_source_plane(mut self, plane: impl Into<String>) -> Self {
        self.source_plane = Some(plane.into());
        self
    }
}

/// Compute a canonical 32-byte SHA-256 `computation_digest` over a slice of
/// [`DeclaredDerivedIndexSpec`]s under [`TAG_DERIVED_INDEX_SPEC_V1`].
pub fn specs_computation_digest(specs: &[DeclaredDerivedIndexSpec]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(64 + specs.len() * 48);
    buf.extend_from_slice(TAG_DERIVED_INDEX_SPEC_V1);
    buf.extend_from_slice(&(specs.len() as u32).to_le_bytes());
    for s in specs {
        buf.extend_from_slice(&(s.index_name.len() as u32).to_le_bytes());
        buf.extend_from_slice(s.index_name.as_bytes());
        buf.extend_from_slice(&(s.collection_path.steps().len() as u32).to_le_bytes());
        for st in s.collection_path.steps() {
            buf.extend_from_slice(&st.field_number.to_le_bytes());
        }
        buf.push(s.kind.tag_byte());
        buf.extend_from_slice(&s.key_field_number.to_le_bytes());
        buf.extend_from_slice(&s.start_ordinal_field_number.unwrap_or(0).to_le_bytes());
        buf.extend_from_slice(&s.end_ordinal_field_number.unwrap_or(0).to_le_bytes());
        let plane = s.source_plane.as_deref().unwrap_or("");
        buf.extend_from_slice(&(plane.len() as u32).to_le_bytes());
        buf.extend_from_slice(plane.as_bytes());
    }
    let th = Sha256Alg::new().hash_parts(&[&buf]);
    *th.as_bytes()
}

#[derive(Debug, Clone, Default)]
struct ConceptAccumulator {
    count: u64,
    /// Multiset of raw `(start_ordinal, end_ordinal)` intervals so removals un-coalesce
    /// overlapping intervals and recompute exact `min_ordinal` / `max_ordinal` without rescanning
    /// the underlying collection.
    raw_intervals: BTreeMap<(u64, u64), u64>,
    /// Cached canonical sorted, disjoint, coalesced intervals (`lo <= hi`, `prev_hi + 1 < next_lo`).
    coalesced: Vec<(u64, u64)>,
}

impl ConceptAccumulator {
    fn add_occurrence(&mut self, interval: Option<(u64, u64)>) {
        self.count += 1;
        if let Some(iv) = interval {
            *self.raw_intervals.entry(iv).or_insert(0) += 1;
        }
    }

    fn remove_occurrence(&mut self, interval: Option<(u64, u64)>) -> Result<(), ArcError> {
        if self.count == 0 {
            return Err(ArcError::DecodeBlock(
                "derived index count underflow during incremental removal".into(),
            ));
        }
        self.count -= 1;
        if let Some(iv) = interval {
            let slot = self.raw_intervals.get_mut(&iv).ok_or_else(|| {
                ArcError::DecodeBlock(format!(
                    "derived index interval {iv:?} missing during incremental removal"
                ))
            })?;
            *slot -= 1;
            if *slot == 0 {
                self.raw_intervals.remove(&iv);
            }
        }
        Ok(())
    }

    fn recompute_coalesced(&mut self) {
        self.coalesced.clear();
        for &(lo, hi) in self.raw_intervals.keys() {
            if let Some(last) = self.coalesced.last_mut()
                && lo <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(hi);
            } else {
                self.coalesced.push((lo, hi));
            }
        }
    }

    fn min_max_ordinals(&self) -> Option<(u64, u64)> {
        let (&(min_lo, _), _) = self.raw_intervals.first_key_value()?;
        let max_hi = self.raw_intervals.keys().map(|&(_, hi)| hi).max()?;
        Some((min_lo, max_hi))
    }

    fn to_entry_node(
        &self,
        kind: DeclaredDerivedIndexKind,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Arc<ProtoNode>, ArcError> {
        let mut fields = BTreeMap::new();
        fields.insert(
            CONCEPT_ENTRY_COUNT_FIELD,
            FieldValue::Scalar(Scalar::Uint64(self.count)),
        );
        match kind {
            DeclaredDerivedIndexKind::CumulativeCount => {}
            DeclaredDerivedIndexKind::WindowedIntervalSet => {
                if !self.coalesced.is_empty() {
                    let mut packed = Vec::with_capacity(self.coalesced.len() * 16);
                    for &(lo, hi) in &self.coalesced {
                        packed.extend_from_slice(&lo.to_le_bytes());
                        packed.extend_from_slice(&hi.to_le_bytes());
                    }
                    fields.insert(
                        CONCEPT_ENTRY_INTERVALS_FIELD,
                        FieldValue::Bytes(Bytes::from(packed)),
                    );
                }
            }
            DeclaredDerivedIndexKind::ConceptGroupRollup => {
                if let Some((min_ord, max_ord)) = self.min_max_ordinals() {
                    fields.insert(
                        CONCEPT_ENTRY_MIN_ORDINAL_FIELD,
                        FieldValue::Scalar(Scalar::Uint64(min_ord)),
                    );
                    fields.insert(
                        CONCEPT_ENTRY_MAX_ORDINAL_FIELD,
                        FieldValue::Scalar(Scalar::Uint64(max_ord)),
                    );
                }
            }
        }
        Ok(Arc::new(ProtoNode::with_chunk_config(
            NodeKind::Message,
            RedactionMode::None,
            fields,
            Vec::new(),
            chunk_config,
        )?))
    }
}

#[derive(Debug, Clone)]
struct BucketMaintainer {
    spec: DeclaredDerivedIndexSpec,
    concepts: BTreeMap<String, ConceptAccumulator>,
    merkle_map: MerkleMap,
    bucket_node: Option<Arc<ProtoNode>>,
}

impl BucketMaintainer {
    fn build_from_state(
        state: &ProtoArc,
        spec: DeclaredDerivedIndexSpec,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        let mut concepts: BTreeMap<String, ConceptAccumulator> = BTreeMap::new();
        visit_collection_elements(state.root(), spec.collection_path.steps(), &mut |elem| {
            if let Some((concept_key, iv)) = extract_element_observation(elem, &spec) {
                concepts.entry(concept_key).or_default().add_occurrence(iv);
            }
            Ok(())
        })?;

        let mut map_entries = Vec::with_capacity(concepts.len());
        for (concept_key, acc) in &mut concepts {
            if spec.kind == DeclaredDerivedIndexKind::WindowedIntervalSet {
                acc.recompute_coalesced();
            }
            let entry_node = acc.to_entry_node(spec.kind, chunk_config)?;
            map_entries.push((
                MapKey::String(concept_key.clone()),
                FieldValue::Message(NodeRef::Hot(entry_node)),
            ));
        }
        let merkle_map = MerkleMap::from_entries_with_chunk_config(map_entries, chunk_config)?;
        let bucket_node = make_bucket_node(&merkle_map, chunk_config)?;
        Ok(Self {
            spec,
            concepts,
            merkle_map,
            bucket_node,
        })
    }

    fn apply_transition(
        &self,
        prev_root: &Arc<ProtoNode>,
        next_root: &Arc<ProtoNode>,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        let mut touched: BTreeSet<String> = BTreeSet::new();
        let mut next_concepts: Option<BTreeMap<String, ConceptAccumulator>> = None;

        diff_collection_elements(
            prev_root,
            next_root,
            self.spec.collection_path.steps(),
            &mut |removed_elem, added_elem| {
                if let Some(rem) = removed_elem
                    && let Some((concept_key, iv)) = extract_element_observation(rem, &self.spec)
                {
                    let map = next_concepts.get_or_insert_with(|| self.concepts.clone());
                    if let Some(acc) = map.get_mut(&concept_key) {
                        acc.remove_occurrence(iv)?;
                        if acc.count == 0 {
                            map.remove(&concept_key);
                        }
                        touched.insert(concept_key);
                    } else {
                        return Err(ArcError::DecodeBlock(format!(
                            "derived index `{}` missing concept `{concept_key}` on removal",
                            self.spec.index_name
                        )));
                    }
                }
                if let Some(add) = added_elem
                    && let Some((concept_key, iv)) = extract_element_observation(add, &self.spec)
                {
                    let map = next_concepts.get_or_insert_with(|| self.concepts.clone());
                    map.entry(concept_key.clone())
                        .or_default()
                        .add_occurrence(iv);
                    touched.insert(concept_key);
                }
                Ok(())
            },
        )?;

        let Some(mut concepts) = next_concepts else {
            return Ok(self.clone());
        };
        if touched.is_empty() {
            return Ok(self.clone());
        }

        let mut edits: Vec<(MapKey, Option<FieldValue>)> = Vec::with_capacity(touched.len());
        for key in touched {
            let mk = MapKey::String(key.clone());
            if let Some(acc) = concepts.get_mut(&key) {
                if self.spec.kind == DeclaredDerivedIndexKind::WindowedIntervalSet {
                    acc.recompute_coalesced();
                }
                let node = acc.to_entry_node(self.spec.kind, chunk_config)?;
                edits.push((mk, Some(FieldValue::Message(NodeRef::Hot(node)))));
            } else {
                edits.push((mk, None));
            }
        }
        let merkle_map = self.merkle_map.fork_batch(&edits)?;
        let bucket_node = make_bucket_node(&merkle_map, chunk_config)?;
        Ok(Self {
            spec: self.spec.clone(),
            concepts,
            merkle_map,
            bucket_node,
        })
    }
}

fn make_bucket_node(
    merkle_map: &MerkleMap,
    chunk_config: ChunkTreeConfig,
) -> Result<Option<Arc<ProtoNode>>, ArcError> {
    if merkle_map.is_empty() {
        return Ok(None);
    }
    let mut fields = BTreeMap::new();
    fields.insert(
        DERIVED_INDEX_ENTRIES_FIELD,
        FieldValue::MerkleMap(Arc::new(merkle_map.clone())),
    );
    Ok(Some(Arc::new(ProtoNode::with_config_and_scheme(
        NodeKind::Message,
        RedactionMode::None,
        MapScheme::Radix16V1 { threshold: 0 },
        fields,
        Vec::new(),
        chunk_config,
    )?)))
}

fn assemble_directory_arc(
    buckets: &BTreeMap<String, BucketMaintainer>,
    chunk_config: ChunkTreeConfig,
) -> Result<ProtoArc, ArcError> {
    let mut dir_entries = BTreeMap::new();
    for (name, b) in buckets {
        if let Some(node) = &b.bucket_node {
            dir_entries.insert(
                MapKey::String(name.clone()),
                FieldValue::Message(NodeRef::Hot(Arc::clone(node))),
            );
        }
    }
    let mut root_fields = BTreeMap::new();
    if !dir_entries.is_empty() {
        root_fields.insert(DERIVED_INDEX_DIR_FIELD, FieldValue::map(dir_entries));
    }
    let root_node = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        root_fields,
        Vec::new(),
        chunk_config,
    )?;
    Ok(ProtoArc::from_node(Arc::new(root_node)))
}

/// Cut-committed declarative derived index directory maintained incrementally alongside a primary
/// [`ProtoArc`] state tree.
#[derive(Debug, Clone)]
pub struct CommittedDerivedIndex {
    specs: Vec<DeclaredDerivedIndexSpec>,
    buckets: BTreeMap<String, BucketMaintainer>,
    index_arc: ProtoArc,
    state_root: TreeHash,
    derived_index_root: TreeHash,
    schema_digest: [u8; 32],
    cut_sequence: u64,
    chunk_config: ChunkTreeConfig,
}

impl CommittedDerivedIndex {
    /// Build a Cut-bound derived index directory from `state` under [`provisional_chunk_config`]
    /// and SHA-256.
    pub fn build(
        state: &ProtoArc,
        specs: &[DeclaredDerivedIndexSpec],
        schema_digest: [u8; 32],
        cut_sequence: u64,
    ) -> Result<Self, ArcError> {
        Self::build_with_config(
            state,
            specs,
            schema_digest,
            cut_sequence,
            provisional_chunk_config(),
            &Sha256Alg::new(),
        )
    }

    /// Build a Cut-bound derived index directory under explicit [`ChunkTreeConfig`] and [`HasherAlg`].
    pub fn build_with_config(
        state: &ProtoArc,
        specs: &[DeclaredDerivedIndexSpec],
        schema_digest: [u8; 32],
        cut_sequence: u64,
        chunk_config: ChunkTreeConfig,
        alg: &dyn HasherAlg,
    ) -> Result<Self, ArcError> {
        chunk_config.validate()?;
        state.require_hot_for_index()?;
        let mut buckets = BTreeMap::new();
        for spec in specs {
            if spec.index_name.is_empty() {
                return Err(ArcError::DecodeBlock(
                    "DeclaredDerivedIndexSpec.index_name must be non-empty".into(),
                ));
            }
            if buckets.contains_key(&spec.index_name) {
                return Err(ArcError::DecodeBlock(format!(
                    "duplicate DeclaredDerivedIndexSpec.index_name `{}`",
                    spec.index_name
                )));
            }
            let b = BucketMaintainer::build_from_state(state, spec.clone(), chunk_config)?;
            buckets.insert(spec.index_name.clone(), b);
        }
        let index_arc = assemble_directory_arc(&buckets, chunk_config)?;
        let state_root = state.root_hash(alg)?;
        let derived_index_root = index_arc.root_hash(alg)?;
        Ok(Self {
            specs: specs.to_vec(),
            buckets,
            index_arc,
            state_root,
            derived_index_root,
            schema_digest,
            cut_sequence,
            chunk_config,
        })
    }

    /// Incrementally advance from `(prev_state, self)` to `next_state` at `self.cut_sequence + 1`
    /// in $O(|\Delta| \log_{16} C)$ time under SHA-256, returning
    /// `(next_index, state_witness, derived_index_witness)` verifiable in `#![no_std]` via
    /// [`protoarc_rule::verify_cut_derived_index_transition_sha256`].
    pub fn apply_state_transition(
        &self,
        prev_state: &ProtoArc,
        next_state: &ProtoArc,
    ) -> Result<(Self, WitnessNode<TreeHash>, WitnessNode<TreeHash>), ArcError> {
        self.apply_state_transition_with(prev_state, next_state, &Sha256Alg::new())
    }

    /// Incrementally advance from `(prev_state, self)` to `next_state` at `self.cut_sequence + 1`
    /// in $O(|\Delta| \log_{16} C)$ time under `alg` (matching `self.state_root.algorithm_id()`),
    /// returning `(next_index, state_witness, derived_index_witness)`.
    pub fn apply_state_transition_with(
        &self,
        prev_state: &ProtoArc,
        next_state: &ProtoArc,
        alg: &dyn HasherAlg,
    ) -> Result<(Self, WitnessNode<TreeHash>, WitnessNode<TreeHash>), ArcError> {
        let prev_hash = prev_state.root_hash(alg)?;
        if prev_hash != self.state_root {
            return Err(ArcError::DecodeBlock(
                "prev_state root_hash does not match CommittedDerivedIndex.state_root".into(),
            ));
        }
        next_state.require_hot_for_index()?;
        if prev_state.root().chunk_config() != next_state.root().chunk_config() {
            return Err(ArcError::DecodeBlock(
                "transition witness requires matching ChunkTreeConfig on prev_state and next_state"
                    .into(),
            ));
        }
        let next_seq = self.cut_sequence.checked_add(1).ok_or_else(|| {
            ArcError::DecodeBlock("CommittedDerivedIndex cut_sequence overflow".into())
        })?;
        let mut next_buckets = BTreeMap::new();
        for (name, bucket) in &self.buckets {
            next_buckets.insert(
                name.clone(),
                bucket.apply_transition(prev_state.root(), next_state.root(), self.chunk_config)?,
            );
        }
        let next_index_arc = assemble_directory_arc(&next_buckets, self.chunk_config)?;
        let state_witness = diff_nodes_to_witness(prev_state.root(), next_state.root(), alg)?;
        let derived_index_witness =
            diff_nodes_to_witness(self.index_arc.root(), next_index_arc.root(), alg)?;
        let next_state_root = next_state.root_hash(alg)?;
        let next_derived_root = next_index_arc.root_hash(alg)?;
        let next = Self {
            specs: self.specs.clone(),
            buckets: next_buckets,
            index_arc: next_index_arc,
            state_root: next_state_root,
            derived_index_root: next_derived_root,
            schema_digest: self.schema_digest,
            cut_sequence: next_seq,
            chunk_config: self.chunk_config,
        };
        Ok((next, state_witness, derived_index_witness))
    }

    /// Incrementally advance from `(prev_state, self)` to `next_state` under `alg` and package a
    /// self-contained [`CutTransitionWitness`] ready for canonical zero-serde wire encoding
    /// (`.to_wire_bytes()`) and `#![no_std]` / zkVM / WASM verification.
    pub fn build_transition_witness(
        &self,
        prev_state: &ProtoArc,
        next_state: &ProtoArc,
        alg: &dyn HasherAlg,
    ) -> Result<(Self, CutTransitionWitness<TreeHash>), ArcError> {
        let prev_cut = self.cut_commitment();
        let (next, state_witness, derived_index_witness) =
            self.apply_state_transition_with(prev_state, next_state, alg)?;
        let next_cut = next.cut_commitment();
        Ok((
            next,
            CutTransitionWitness::new(prev_cut, next_cut, state_witness, derived_index_witness),
        ))
    }

    /// Underlying canonical `PARC3` v2 [`ProtoArc`] representing the Cut's derived index directory.
    pub fn index_arc(&self) -> &ProtoArc {
        &self.index_arc
    }

    /// Declared secondary index specifications maintained by this directory.
    pub fn specs(&self) -> &[DeclaredDerivedIndexSpec] {
        &self.specs
    }

    /// [`ChunkTreeConfig`] used for this derived index directory.
    pub fn chunk_config(&self) -> ChunkTreeConfig {
        self.chunk_config
    }

    /// Return the `#![no_std]` [`CutCommitment`] binding `(cut_sequence, state_root, derived_index_root, schema_digest)`.
    pub fn cut_commitment(&self) -> CutCommitment<TreeHash> {
        CutCommitment {
            cut_sequence: self.cut_sequence,
            state_root: self.state_root,
            derived_index_root: self.derived_index_root,
            schema_digest: self.schema_digest,
        }
    }

    /// Compute the [`protoarc_rule::TAG_CUT_V1`] digest authenticating [`Self::cut_commitment`].
    pub fn cut_digest(&self) -> Result<TreeHash, ArcError> {
        Ok(compute_cut_commitment(&self.cut_commitment())?)
    }

    /// Exact active count of `concept_key` in `index_name` (`0` when absent).
    pub fn concept_count(&self, index_name: &str, concept_key: &str) -> u64 {
        self.buckets
            .get(index_name)
            .and_then(|b| b.concepts.get(concept_key))
            .map_or(0, |c| c.count)
    }

    /// Generate an $O(\log_{16} C)$ `#![no_std]`-verifiable inclusion proof for `(index_name, concept_key)`
    /// (verifiable via [`protoarc_rule::verify_cut_indexed_inclusion`]).
    pub fn prove_inclusion(
        &self,
        index_name: &str,
        concept_key: &str,
    ) -> Result<FieldProof<TreeHash>, ArcError> {
        self.prove_inclusion_with(index_name, concept_key, &Sha256Alg::new())
    }

    /// Generate an $O(\log_{16} C)$ inclusion proof under `alg`.
    pub fn prove_inclusion_with(
        &self,
        index_name: &str,
        concept_key: &str,
        alg: &dyn HasherAlg,
    ) -> Result<FieldProof<TreeHash>, ArcError> {
        let path = derived_index_count_path(index_name, concept_key);
        self.index_arc.prove_with(&path, alg)
    }

    /// Generate an $O(\log_{16} C)$ `#![no_std]`-verifiable matched negative proof for an absent
    /// `(index_name, concept_key)` (verifiable via [`protoarc_rule::verify_cut_indexed_absence`]).
    pub fn prove_absence(
        &self,
        index_name: &str,
        concept_key: &str,
    ) -> Result<MapFieldAbsenceProof<TreeHash>, ArcError> {
        self.prove_absence_with(index_name, concept_key, &Sha256Alg::new())
    }

    /// Generate an $O(\log_{16} C)$ absence proof under `alg`.
    pub fn prove_absence_with(
        &self,
        index_name: &str,
        concept_key: &str,
        alg: &dyn HasherAlg,
    ) -> Result<MapFieldAbsenceProof<TreeHash>, ArcError> {
        let Some(bucket) = self.buckets.get(index_name) else {
            return Err(ArcError::DecodeBlock(format!(
                "unknown derived index `{index_name}`"
            )));
        };
        if bucket.bucket_node.is_none() {
            // Bucket has zero entries, so `index_name` is omitted from root field 1 (`indexes`).
            return self.index_arc.prove_map_absence(
                &FieldPath::fields(&[DERIVED_INDEX_DIR_FIELD]),
                &MapKey::String(index_name.into()),
                alg,
            );
        }
        self.index_arc.prove_map_absence(
            &derived_index_entries_map_path(index_name),
            &MapKey::String(concept_key.into()),
            alg,
        )
    }

    /// Generate a `#![no_std]`-verifiable [`CutWindowedWashoutProof`] proving `concept_key` has
    /// zero occurrences intersecting `[window_start, window_end]` in a
    /// [`DeclaredDerivedIndexKind::WindowedIntervalSet`] index.
    ///
    /// When the concept's packed interval history exceeds `chunk_config.inline_bytes_threshold`,
    /// emits [`CutWindowedWashoutProof::DisjointIntervalRange`] opening only the 16- or 32-byte
    /// bracketing interval slice without disclosing any other historical intervals.
    pub fn prove_windowed_washout(
        &self,
        index_name: &str,
        concept_key: &str,
        window_start: u64,
        window_end: u64,
    ) -> Result<CutWindowedWashoutProof<TreeHash>, ArcError> {
        self.prove_windowed_washout_with(
            index_name,
            concept_key,
            window_start,
            window_end,
            &Sha256Alg::new(),
        )
    }

    /// Generate a [`CutWindowedWashoutProof`] under `alg`.
    pub fn prove_windowed_washout_with(
        &self,
        index_name: &str,
        concept_key: &str,
        window_start: u64,
        window_end: u64,
        alg: &dyn HasherAlg,
    ) -> Result<CutWindowedWashoutProof<TreeHash>, ArcError> {
        if window_start > window_end {
            return Err(ArcError::DecodeBlock(format!(
                "invalid washout window [{window_start}, {window_end}]"
            )));
        }
        let Some(bucket) = self.buckets.get(index_name) else {
            return Err(ArcError::DecodeBlock(format!(
                "unknown derived index `{index_name}`"
            )));
        };
        if bucket.spec.kind != DeclaredDerivedIndexKind::WindowedIntervalSet {
            return Err(ArcError::DecodeBlock(format!(
                "derived index `{index_name}` is {:?}, not WindowedIntervalSet",
                bucket.spec.kind
            )));
        }
        let Some(acc) = bucket.concepts.get(concept_key) else {
            return Ok(CutWindowedWashoutProof::ConceptAbsent(
                self.prove_absence_with(index_name, concept_key, alg)?,
            ));
        };

        // Binary search for the first coalesced interval with `hi >= window_start`.
        let coalesced = &acc.coalesced;
        let idx = coalesced.partition_point(|&(_, hi)| hi < window_start);
        if idx < coalesced.len() && coalesced[idx].0 <= window_end {
            return Err(ArcError::DecodeBlock(format!(
                "concept `{concept_key}` in `{index_name}` has interval {:?} intersecting washout window [{window_start}, {window_end}]",
                coalesced[idx]
            )));
        }

        let intervals_path = derived_index_intervals_path(index_name, concept_key);
        let packed_len = coalesced.len() * 16;
        if packed_len <= self.chunk_config.inline_bytes_threshold {
            let fp = self.index_arc.prove_with(&intervals_path, alg)?;
            return Ok(CutWindowedWashoutProof::DisjointIntervals(fp));
        }

        let (req_start, req_end) = if idx == 0 {
            (0u64, 16u64)
        } else if idx == coalesced.len() {
            ((packed_len - 16) as u64, packed_len as u64)
        } else {
            (((idx - 1) * 16) as u64, ((idx + 1) * 16) as u64)
        };
        let rp = self.index_arc.prove_byte_range_with(
            &intervals_path,
            ByteRange::bounded(req_start, req_end),
            alg,
        )?;
        Ok(CutWindowedWashoutProof::DisjointIntervalRange(rp))
    }

    /// Package this [`CommittedDerivedIndex`]'s `ProtoArc` into a plane-authorized
    /// [`CutBoundDerivedIndex<ProtoArc>`] with full key and ordinal dependency basis for
    /// `UseClassSieve` authorized delivery and `"PCD1"` cold serialization.
    pub fn into_cut_bound_index(
        self,
        plane_cuts: BTreeMap<String, TreeHash>,
        default_plane: &str,
    ) -> Result<CutBoundDerivedIndex<ProtoArc>, SieveError> {
        let mut required_planes = BTreeSet::new();
        let mut positive_keys = BTreeSet::new();
        let mut positive_ordinals = BTreeSet::new();
        for b in self.buckets.values() {
            let plane = b
                .spec
                .source_plane
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(default_plane);
            required_planes.insert(plane.to_string());
            for (k, acc) in &b.concepts {
                positive_keys.insert(k.clone());
                for &(lo, hi) in &acc.coalesced {
                    positive_ordinals.insert(lo);
                    positive_ordinals.insert(hi);
                }
            }
        }
        if required_planes.is_empty() && !default_plane.is_empty() {
            required_planes.insert(default_plane.to_string());
        }
        let binding = DescriptorBinding {
            schema_digest: self.schema_digest,
            computation_digest: specs_computation_digest(&self.specs),
        };
        let dependencies = IndexDependencyBasis {
            positive_keys,
            searched_ranges: Vec::new(),
            negative_ranges: Vec::new(),
            positive_ordinals,
            searched_ordinal_ranges: Vec::new(),
            negative_ordinal_ranges: Vec::new(),
            coverage_complete: true,
        };
        CutBoundDerivedIndex::new(
            self.index_arc,
            plane_cuts,
            binding,
            required_planes,
            dependencies,
        )
    }
}

trait RequireHotExt {
    fn require_hot_for_index(&self) -> Result<(), ArcError>;
}

impl RequireHotExt for ProtoArc {
    fn require_hot_for_index(&self) -> Result<(), ArcError> {
        if self.mode() != RedactionMode::None {
            return Err(ArcError::UnsupportedInMode {
                mode: self.mode(),
                operation: "CommittedDerivedIndex maintenance",
            });
        }
        Ok(())
    }
}

fn extract_element_observation(
    elem: &ProtoNode,
    spec: &DeclaredDerivedIndexSpec,
) -> Option<(String, Option<(u64, u64)>)> {
    let key = extract_concept_key(elem, spec.key_field_number)?;
    let interval = match spec.kind {
        DeclaredDerivedIndexKind::CumulativeCount => None,
        DeclaredDerivedIndexKind::WindowedIntervalSet => {
            let start = spec
                .start_ordinal_field_number
                .and_then(|f| extract_ordinal(elem, f))
                .unwrap_or(0);
            let end = spec
                .end_ordinal_field_number
                .and_then(|f| extract_ordinal(elem, f))
                .unwrap_or(start)
                .max(start);
            Some((start, end))
        }
        DeclaredDerivedIndexKind::ConceptGroupRollup => spec
            .start_ordinal_field_number
            .and_then(|f| extract_ordinal(elem, f))
            .map(|start| {
                let end = spec
                    .end_ordinal_field_number
                    .and_then(|ef| extract_ordinal(elem, ef))
                    .unwrap_or(start)
                    .max(start);
                (start, end)
            }),
    };
    Some((key, interval))
}

fn extract_concept_key(elem: &ProtoNode, field_number: u32) -> Option<String> {
    match elem.fields().get(&field_number)? {
        FieldValue::String(s) if !s.is_empty() => Some(s.to_string()),
        FieldValue::Scalar(s) => match *s {
            Scalar::Int32(v) | Scalar::Enum(v) => Some(v.to_string()),
            Scalar::Int64(v) => Some(v.to_string()),
            Scalar::Uint32(v) => Some(v.to_string()),
            Scalar::Uint64(v) => Some(v.to_string()),
            _ => None,
        },
        _ => None,
    }
}

fn extract_ordinal(elem: &ProtoNode, field_number: u32) -> Option<u64> {
    match elem.fields().get(&field_number)? {
        FieldValue::Scalar(s) => match *s {
            Scalar::Uint64(v) => Some(v),
            Scalar::Uint32(v) => Some(u64::from(v)),
            Scalar::Int64(v) if v >= 0 => Some(v as u64),
            Scalar::Int32(v) if v >= 0 => Some(v as u64),
            _ => None,
        },
        _ => None,
    }
}

fn visit_collection_elements(
    node: &ProtoNode,
    steps: &[crate::path::PathStep],
    f: &mut dyn FnMut(&ProtoNode) -> Result<(), ArcError>,
) -> Result<(), ArcError> {
    let Some((head, tail)) = steps.split_first() else {
        return Err(ArcError::EmptyPath);
    };
    if head.subscript.is_some() {
        return Err(ArcError::DecodeBlock(
            "DeclaredDerivedIndexSpec.collection_path steps must not carry subscripts".into(),
        ));
    }
    let Some(val) = node.fields().get(&head.field_number) else {
        return Ok(());
    };
    if !tail.is_empty() {
        return match val {
            FieldValue::Message(NodeRef::Hot(child)) => visit_collection_elements(child, tail, f),
            FieldValue::Message(NodeRef::Cold(c)) => Err(ArcError::ColdNode(c.primary())),
            FieldValue::Stub(_) => Err(ArcError::HiddenValue {
                field_number: head.field_number,
            }),
            _ => Err(ArcError::NotAMessage {
                field_number: head.field_number,
            }),
        };
    }
    emit_collection_value(head.field_number, val, f)
}

fn emit_collection_value(
    field_number: u32,
    val: &FieldValue,
    f: &mut dyn FnMut(&ProtoNode) -> Result<(), ArcError>,
) -> Result<(), ArcError> {
    match val {
        FieldValue::Map(entries) => {
            for v in entries.values() {
                emit_element_value(field_number, v, f)?;
            }
            Ok(())
        }
        FieldValue::MerkleMap(mm) => {
            mm.try_for_each_entry(|_k, v| emit_element_value(field_number, v, f))
        }
        FieldValue::Repeated(items) => {
            for v in items.iter() {
                emit_element_value(field_number, v, f)?;
            }
            Ok(())
        }
        FieldValue::ColdRepeated(cold) => Err(ArcError::ColdList(cold.root().primary())),
        FieldValue::Stub(_) => Err(ArcError::HiddenValue { field_number }),
        _ => Err(ArcError::DecodeBlock(format!(
            "field {field_number} is neither a map nor a repeated message collection"
        ))),
    }
}

fn emit_element_value(
    field_number: u32,
    val: &FieldValue,
    f: &mut dyn FnMut(&ProtoNode) -> Result<(), ArcError>,
) -> Result<(), ArcError> {
    match val {
        FieldValue::Message(NodeRef::Hot(n)) => f(n),
        FieldValue::Message(NodeRef::Cold(c)) => Err(ArcError::ColdNode(c.primary())),
        FieldValue::Stub(_) => Err(ArcError::HiddenValue { field_number }),
        _ => Err(ArcError::NotAMessage { field_number }),
    }
}

type ElementDeltaFn<'a> =
    dyn FnMut(Option<&ProtoNode>, Option<&ProtoNode>) -> Result<(), ArcError> + 'a;

fn diff_collection_elements(
    prev: &Arc<ProtoNode>,
    next: &Arc<ProtoNode>,
    steps: &[crate::path::PathStep],
    f: &mut ElementDeltaFn<'_>,
) -> Result<(), ArcError> {
    if Arc::ptr_eq(prev, next) {
        return Ok(());
    }
    let Some((head, tail)) = steps.split_first() else {
        return Err(ArcError::EmptyPath);
    };
    if let Some(sub) = &head.subscript {
        return Err(match sub {
            Subscript::Wildcard | Subscript::Range(_) => ArcError::inexact(head.field_number, sub),
            _ => ArcError::DecodeBlock(
                "DeclaredDerivedIndexSpec.collection_path steps must not carry subscripts".into(),
            ),
        });
    }
    let pv = prev.fields().get(&head.field_number);
    let nv = next.fields().get(&head.field_number);

    if !tail.is_empty() {
        return match (pv, nv) {
            (None, None) => Ok(()),
            (Some(FieldValue::Message(NodeRef::Hot(a))), None) => {
                visit_collection_elements(a, tail, &mut |rem| f(Some(rem), None))
            }
            (None, Some(FieldValue::Message(NodeRef::Hot(b)))) => {
                visit_collection_elements(b, tail, &mut |add| f(None, Some(add)))
            }
            (
                Some(FieldValue::Message(NodeRef::Hot(a))),
                Some(FieldValue::Message(NodeRef::Hot(b))),
            ) => diff_collection_elements(a, b, tail, f),
            (Some(FieldValue::Message(NodeRef::Cold(c))), _)
            | (_, Some(FieldValue::Message(NodeRef::Cold(c)))) => {
                Err(ArcError::ColdNode(c.primary()))
            }
            _ => Err(ArcError::NotAMessage {
                field_number: head.field_number,
            }),
        };
    }

    match (pv, nv) {
        (None, None) => Ok(()),
        (Some(old_col), None) => {
            emit_collection_value(head.field_number, old_col, &mut |rem| f(Some(rem), None))
        }
        (None, Some(new_col)) => {
            emit_collection_value(head.field_number, new_col, &mut |add| f(None, Some(add)))
        }
        (Some(FieldValue::Map(a)), Some(FieldValue::Map(b))) => {
            if Arc::ptr_eq(a, b) {
                return Ok(());
            }
            for (k, va) in a.iter() {
                match b.get(k) {
                    None => {
                        let na = as_hot_element(head.field_number, va)?;
                        f(Some(na), None)?;
                    }
                    Some(vb) => {
                        let na = as_hot_element(head.field_number, va)?;
                        let nb = as_hot_element(head.field_number, vb)?;
                        if !Arc::ptr_eq(na, nb) && va != vb {
                            f(Some(na), Some(nb))?;
                        }
                    }
                }
            }
            for (k, vb) in b.iter() {
                if !a.contains_key(k) {
                    let nb = as_hot_element(head.field_number, vb)?;
                    f(None, Some(nb))?;
                }
            }
            Ok(())
        }
        (Some(FieldValue::MerkleMap(a)), Some(FieldValue::MerkleMap(b))) => {
            a.try_diff_entries(b, |_k, old_v, new_v| {
                let rem = match old_v {
                    Some(v) => Some(as_hot_element(head.field_number, v)?.as_ref()),
                    None => None,
                };
                let add = match new_v {
                    Some(v) => Some(as_hot_element(head.field_number, v)?.as_ref()),
                    None => None,
                };
                if let (Some(ra), Some(rb)) = (old_v, new_v)
                    && let (
                        FieldValue::Message(NodeRef::Hot(na)),
                        FieldValue::Message(NodeRef::Hot(nb)),
                    ) = (ra, rb)
                    && Arc::ptr_eq(na, nb)
                {
                    return Ok(());
                }
                f(rem, add)
            })
        }
        (Some(FieldValue::Map(a)), Some(FieldValue::MerkleMap(b))) => {
            let b_entries = b.collect_entries_checked()?;
            for (k, va) in a.iter() {
                match b_entries.get(k) {
                    None => f(Some(as_hot_element(head.field_number, va)?), None)?,
                    Some(vb) => {
                        let na = as_hot_element(head.field_number, va)?;
                        let nb = as_hot_element(head.field_number, vb)?;
                        if !Arc::ptr_eq(na, nb) && va != vb {
                            f(Some(na), Some(nb))?;
                        }
                    }
                }
            }
            for (k, vb) in &b_entries {
                if !a.contains_key(k) {
                    f(None, Some(as_hot_element(head.field_number, vb)?))?;
                }
            }
            Ok(())
        }
        (Some(FieldValue::MerkleMap(a)), Some(FieldValue::Map(b))) => {
            let a_entries = a.collect_entries_checked()?;
            for (k, va) in &a_entries {
                match b.get(k) {
                    None => f(Some(as_hot_element(head.field_number, va)?), None)?,
                    Some(vb) => {
                        let na = as_hot_element(head.field_number, va)?;
                        let nb = as_hot_element(head.field_number, vb)?;
                        if !Arc::ptr_eq(na, nb) && va != vb {
                            f(Some(na), Some(nb))?;
                        }
                    }
                }
            }
            for (k, vb) in b.iter() {
                if !a_entries.contains_key(k) {
                    f(None, Some(as_hot_element(head.field_number, vb)?))?;
                }
            }
            Ok(())
        }
        (Some(FieldValue::Repeated(a)), Some(FieldValue::Repeated(b))) => {
            if Arc::ptr_eq(a, b) {
                return Ok(());
            }
            let common = a.len().min(b.len());
            for i in 0..common {
                let na = as_hot_element(head.field_number, &a[i])?;
                let nb = as_hot_element(head.field_number, &b[i])?;
                if !Arc::ptr_eq(na, nb) && a[i] != b[i] {
                    f(Some(na), Some(nb))?;
                }
            }
            for item in &a[common..] {
                f(Some(as_hot_element(head.field_number, item)?), None)?;
            }
            for item in &b[common..] {
                f(None, Some(as_hot_element(head.field_number, item)?))?;
            }
            Ok(())
        }
        (Some(FieldValue::ColdRepeated(c)), _) | (_, Some(FieldValue::ColdRepeated(c))) => {
            Err(ArcError::ColdList(c.root().primary()))
        }
        _ => Err(ArcError::DecodeBlock(format!(
            "field {} changed collection type incompatibly across Cut transition",
            head.field_number
        ))),
    }
}

fn as_hot_element(field_number: u32, val: &FieldValue) -> Result<&Arc<ProtoNode>, ArcError> {
    match val {
        FieldValue::Message(NodeRef::Hot(n)) => Ok(n),
        FieldValue::Message(NodeRef::Cold(c)) => Err(ArcError::ColdNode(c.primary())),
        FieldValue::Stub(_) => Err(ArcError::HiddenValue { field_number }),
        _ => Err(ArcError::NotAMessage { field_number }),
    }
}
