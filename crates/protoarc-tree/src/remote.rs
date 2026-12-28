// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(feature = "blake3")]
use protoarc_rule::Blake3Alg;
#[cfg(feature = "keccak256")]
use protoarc_rule::Keccak256Alg;
use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, FieldProof, HasherAlg, MapFieldAbsenceProof, MapKey,
    RedactionMode, Sha256Alg, TreeHash, UpdateWitness, WitnessNode,
};

use crate::diff::{EditOp, FieldDiff};
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode, require_exact};
use crate::path::{FieldPath, PathStep, Subscript};
use crate::store::{
    BlockStore, DecodeOptions, dehydrate_node_with, hydrate_bytes_from_store,
    hydrate_list_from_store, hydrate_string_from_store, load_arc_node_cached,
};
use crate::traits::{ColdTree, ProtoTree, ProvableTree, RootedTree, ValueView};
use crate::value::FieldValue;

/// Lightweight remote / KV / Spanner-style tree handle storing only `(root: TreeHash, store: Arc<S>)`.
///
/// Cloning is `O(1)` (`TreeHash` copy + `Arc::clone`). Reads, forks, selections, projections,
/// and proofs lazily hydrate only the blocks along touched paths from `S`, and mutations write back
/// only newly created dirty blocks. A path that indexes into a list collection hydrates that
/// whole list (its collection blocks, with message elements left `Cold`); `ColdView` reads a
/// single element through its leaf path alone.
#[derive(Debug)]
pub struct StoreBackedTree<S: BlockStore + ?Sized> {
    root: TreeHash,
    store: Arc<S>,
    opts: DecodeOptions,
    chunk_config: ChunkTreeConfig,
    mode: RedactionMode,
    node_cache: Option<Arc<crate::cache::NodeCache>>,
}

impl<S: BlockStore + ?Sized> Clone for StoreBackedTree<S> {
    fn clone(&self) -> Self {
        Self {
            root: self.root,
            store: Arc::clone(&self.store),
            opts: self.opts,
            chunk_config: self.chunk_config,
            mode: self.mode,
            node_cache: self.node_cache.clone(),
        }
    }
}

impl<S: BlockStore + ?Sized> StoreBackedTree<S> {
    /// Wrap an existing root [`TreeHash`] backed by `store` with explicit decode options,
    /// chunk configuration and redaction mode (no implicit fallback to provisional defaults).
    /// Every block read is refused if its magic names another mode.
    pub fn new(
        root: TreeHash,
        store: Arc<S>,
        opts: DecodeOptions,
        chunk_config: ChunkTreeConfig,
        mode: RedactionMode,
    ) -> Self {
        Self {
            root,
            store,
            opts,
            chunk_config,
            mode,
            node_cache: None,
        }
    }

    /// Dehydrate `arc` into `store` under SHA-256 and return a [`StoreBackedTree`] handle in
    /// `arc`'s redaction mode.
    pub fn from_proto_arc(arc: &ProtoArc, store: Arc<S>) -> Result<Self, ArcError> {
        let root = arc.dehydrate(&*store)?;
        Ok(Self {
            root,
            store,
            opts: DecodeOptions::untrusted(),
            chunk_config: *arc.root().chunk_config(),
            mode: arc.mode(),
            node_cache: None,
        })
    }

    /// Attach a decoded [`NodeCache`](crate::cache::NodeCache) so repeated reads and forks
    /// reuse decoded `Arc<ProtoNode>` instances across calls without re-decoding blocks.
    #[must_use]
    pub fn with_node_cache(mut self, cache: Arc<crate::cache::NodeCache>) -> Self {
        self.node_cache = Some(cache);
        self
    }

    /// Attached decoded-node cache, if configured.
    pub fn node_cache(&self) -> Option<&Arc<crate::cache::NodeCache>> {
        self.node_cache.as_ref()
    }

    /// The redaction mode of the stored tree.
    pub fn mode(&self) -> RedactionMode {
        self.mode
    }

    /// Current root commitment [`TreeHash`].
    pub fn root(&self) -> TreeHash {
        self.root
    }

    /// Backing [`BlockStore`] handle.
    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    fn alg_for_root(&self) -> Result<&'static dyn HasherAlg, ArcError> {
        static SHA256: Sha256Alg = Sha256Alg::new();
        #[cfg(feature = "blake3")]
        static BLAKE3: Blake3Alg = Blake3Alg::new();
        #[cfg(feature = "keccak256")]
        static KECCAK256: Keccak256Alg = Keccak256Alg::new();
        match self.root.algorithm_id() {
            AlgorithmId::SHA256 => Ok(&SHA256),
            #[cfg(feature = "blake3")]
            AlgorithmId::BLAKE3 => Ok(&BLAKE3),
            #[cfg(feature = "keccak256")]
            AlgorithmId::KECCAK256 => Ok(&KECCAK256),
            other => Err(ArcError::MissingAlgorithmHash { algorithm: other }),
        }
    }

    fn load_root_arc_with_store(
        &self,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<ProtoArc, ArcError> {
        let root = load_arc_node_cached(
            self.root,
            alg,
            store,
            &self.opts,
            self.chunk_config,
            self.mode,
            self.node_cache.as_deref(),
        )?;
        Ok(ProtoArc::from_node(root))
    }

    fn load_sparse<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a FieldPath>,
        alg: &dyn HasherAlg,
    ) -> Result<ProtoArc, ArcError> {
        self.load_sparse_with_store(paths, alg, &*self.store)
    }

    fn load_sparse_with_store<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a FieldPath>,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<ProtoArc, ArcError> {
        let mut arc = self.load_root_arc_with_store(alg, store)?;
        let cache = self.node_cache.as_deref();
        for path in paths {
            if !path.is_empty() {
                let hydrated = crate::node::hydrate_node_path_with_cache(
                    arc.root(),
                    path.steps(),
                    alg,
                    store,
                    &self.opts,
                    self.chunk_config,
                    cache,
                )?;
                arc = ProtoArc::from_node(hydrated);
            }
        }
        Ok(arc)
    }

    fn get_in_cached_node(
        &self,
        node: Arc<ProtoNode>,
        steps: &[PathStep],
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<Option<ValueView<'static>>, ArcError> {
        let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;
        let Some(val) = node.fields().get(&head.field_number) else {
            return Ok(None);
        };
        let owned_cold_elem: Option<FieldValue>;
        let selected: &FieldValue = match &head.subscript {
            None => val,
            Some(Subscript::Index(idx)) => match val {
                FieldValue::Repeated(items) => match items.get(*idx) {
                    Some(item) => item,
                    None => return Ok(None),
                },
                FieldValue::ColdRepeated(cold) => {
                    let (mut items, _) =
                        hydrate_list_from_store(cold, alg, store, &self.opts, self.mode)?;
                    if *idx >= items.len() {
                        return Ok(None);
                    }
                    owned_cold_elem = Some(items.swap_remove(*idx));
                    owned_cold_elem.as_ref().expect("just set")
                }
                _ => {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                }
            },
            Some(Subscript::Key(k)) => match val {
                FieldValue::Map(entries) => match entries.get(k) {
                    Some(v) => v,
                    None => return Ok(None),
                },
                _ => {
                    return Err(ArcError::NotAMap {
                        field_number: head.field_number,
                    });
                }
            },
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                return Err(ArcError::inexact(head.field_number, s));
            }
        };

        let alg_id = alg.algorithm_id();
        if tail.is_empty() {
            return match selected {
                FieldValue::ColdBytes(cold) => {
                    let target = cold
                        .get(alg_id)
                        .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                    let bytes = hydrate_bytes_from_store(target, alg, store, &self.opts)?;
                    Ok(Some(ValueView::Bytes(std::borrow::Cow::Owned(
                        bytes.to_vec(),
                    ))))
                }
                FieldValue::ColdString(cold) => {
                    let target = cold
                        .get(alg_id)
                        .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                    let s = hydrate_string_from_store(target, alg, store, &self.opts)?;
                    Ok(Some(ValueView::String(std::borrow::Cow::Owned(
                        s.to_string(),
                    ))))
                }
                FieldValue::ColdRepeated(cold) => {
                    let (items, _) =
                        hydrate_list_from_store(cold, alg, store, &self.opts, self.mode)?;
                    Ok(Some(ValueView::Repeated(items.len())))
                }
                other => Ok(Some(ValueView::from_field_value(other).into_owned())),
            };
        }

        match selected {
            FieldValue::Message(NodeRef::Hot(child)) => {
                self.get_in_cached_node(Arc::clone(child), tail, alg, store)
            }
            FieldValue::Message(NodeRef::Cold(cold)) => {
                let target = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                let child = load_arc_node_cached(
                    target,
                    alg,
                    store,
                    &self.opts,
                    self.chunk_config,
                    self.mode,
                    self.node_cache.as_deref(),
                )?;
                self.get_in_cached_node(child, tail, alg, store)
            }
            _ => Err(ArcError::NotAMessage {
                field_number: head.field_number,
            }),
        }
    }

    /// Observed lookup hydrating only blocks along `path`, reporting cold fetches and chunk reads.
    #[inline]
    pub fn get_observed(
        &self,
        path: &FieldPath,
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Option<ValueView<'_>>, ArcError> {
        // Refuse a wildcard or range before any block is read.
        require_exact(path)?;
        let observed_store = ObservedBlockStore::new(&*self.store, observer);
        let alg = self.alg_for_root()?;
        let out = if self.node_cache.is_some() {
            let arc = self.load_root_arc_with_store(alg, &observed_store)?;
            self.get_in_cached_node(Arc::clone(arc.root()), path.steps(), alg, &observed_store)?
        } else {
            let arc = self.load_sparse_with_store(std::iter::once(path), alg, &observed_store)?;
            arc.get(path)?
                .map(|fv| ValueView::from_field_value(fv).into_owned())
        };
        observer.on_get(path, out.is_some());
        Ok(out)
    }

    /// Observed batch lookup hydrating only blocks along `paths`, reporting cold fetches and chunk reads.
    #[inline]
    pub fn get_many_observed(
        &self,
        paths: &[FieldPath],
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Vec<Option<ValueView<'_>>>, ArcError> {
        for path in paths {
            require_exact(path)?;
        }
        let observed_store = ObservedBlockStore::new(&*self.store, observer);
        let alg = self.alg_for_root()?;
        let mut out = Vec::with_capacity(paths.len());
        if self.node_cache.is_some() {
            let arc = self.load_root_arc_with_store(alg, &observed_store)?;
            for path in paths {
                let v = self.get_in_cached_node(
                    Arc::clone(arc.root()),
                    path.steps(),
                    alg,
                    &observed_store,
                )?;
                observer.on_get(path, v.is_some());
                out.push(v);
            }
        } else {
            let arc = self.load_sparse_with_store(paths.iter(), alg, &observed_store)?;
            for path in paths {
                let v = arc
                    .get(path)?
                    .map(|fv| ValueView::from_field_value(fv).into_owned());
                observer.on_get(path, v.is_some());
                out.push(v);
            }
        }
        Ok(out)
    }

    /// Observed copy-on-write fork over cold store blocks, reporting reads and fork edits.
    #[inline]
    pub fn fork_observed(
        &self,
        diff: &FieldDiff,
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Self, ArcError> {
        if diff.is_empty() {
            observer.on_fork(0);
            return Ok(self.clone());
        }
        for edit in diff.edits() {
            require_exact(&edit.path)?;
        }
        let observed_store = ObservedBlockStore::new(&*self.store, observer);
        let alg = self.alg_for_root()?;
        // Hydrate only ancestor message paths so overwritten ColdBytes/ColdString leaves
        // do not incur remote reads before replacement. An edit of one list element needs
        // its list's elements, so a last step with an index also hydrates that list (the
        // list itself, not the element).
        let mut parent_paths: Vec<FieldPath> = Vec::new();
        for edit in diff.edits() {
            let steps = edit.path.steps();
            let (last, parents) = steps.split_last().ok_or(ArcError::EmptyPath)?;
            if !parents.is_empty() {
                parent_paths.push(FieldPath::new(parents.to_vec()));
            }
            if matches!(last.subscript, Some(Subscript::Index(_))) {
                let mut list = parents.to_vec();
                list.push(PathStep::field(last.field_number));
                parent_paths.push(FieldPath::new(list));
            }
        }
        let arc = self.load_sparse_with_store(parent_paths.iter(), alg, &observed_store)?;
        let forked = arc.fork_observed(diff, observer)?;
        let new_root = dehydrate_node_with(forked.root(), alg, &*self.store)?;
        if let Some(cache) = self.node_cache.as_deref() {
            cache.insert(
                new_root,
                self.chunk_config,
                self.mode,
                Arc::clone(forked.root()),
                estimate_node_bytes(forked.root()),
                true,
            );
        }
        Ok(Self {
            root: new_root,
            store: Arc::clone(&self.store),
            opts: self.opts,
            chunk_config: self.chunk_config,
            mode: self.mode,
            node_cache: self.node_cache.clone(),
        })
    }
}

fn estimate_node_bytes(node: &ProtoNode) -> usize {
    64 + node.fields().len() * 64 + node.unknown().len() * 32
}

#[inline]
fn is_chunk_block(bytes: &[u8]) -> bool {
    matches!(
        protoarc_rule::BlockKind::split(bytes),
        Ok((
            protoarc_rule::BlockKind::ByteChunkLeaf
                | protoarc_rule::BlockKind::ByteChunkNode
                | protoarc_rule::BlockKind::ByteChunkRoot
                | protoarc_rule::BlockKind::CollectionRoot
                | protoarc_rule::BlockKind::CollectionNode
                | protoarc_rule::BlockKind::CollectionChunk
                | protoarc_rule::BlockKind::PlainHashCollectionRoot
                | protoarc_rule::BlockKind::PlainHashCollectionNode
                | protoarc_rule::BlockKind::PlainHashCollectionChunk,
            _
        ))
    )
}

struct ObservedBlockStore<'a, S: BlockStore + ?Sized, O: crate::observer::ProtoArcObserver + ?Sized>
{
    inner: &'a S,
    observer: &'a O,
}

impl<'a, S: BlockStore + ?Sized, O: crate::observer::ProtoArcObserver + ?Sized>
    ObservedBlockStore<'a, S, O>
{
    #[inline]
    fn new(inner: &'a S, observer: &'a O) -> Self {
        Self { inner, observer }
    }

    #[inline]
    fn record_get(&self, out: &Option<bytes::Bytes>) {
        match out {
            Some(bytes) => {
                self.observer.on_cold_fetch(bytes.len(), true);
                if is_chunk_block(bytes) {
                    self.observer.on_chunk_read(bytes.len());
                }
            }
            None => self.observer.on_cold_fetch(0, false),
        }
    }
}

impl<S: BlockStore + ?Sized, O: crate::observer::ProtoArcObserver + ?Sized> BlockStore
    for ObservedBlockStore<'_, S, O>
{
    #[inline]
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, crate::store::StoreError> {
        let out = self.inner.get(hash)?;
        self.record_get(&out);
        Ok(out)
    }

    #[inline]
    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), crate::store::StoreError> {
        self.inner.put(hash, bytes)
    }

    #[inline]
    fn contains(&self, hash: &TreeHash) -> Result<bool, crate::store::StoreError> {
        self.inner.contains(hash)
    }

    #[inline]
    fn get_many(
        &self,
        hashes: &[TreeHash],
    ) -> Result<Vec<Option<bytes::Bytes>>, crate::store::StoreError> {
        let outs = self.inner.get_many(hashes)?;
        for out in &outs {
            self.record_get(out);
        }
        Ok(outs)
    }

    #[inline]
    fn put_many(
        &self,
        blocks: &[(TreeHash, bytes::Bytes)],
    ) -> Result<(), crate::store::StoreError> {
        self.inner.put_many(blocks)
    }

    #[inline]
    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, crate::store::StoreError> {
        self.inner.contains_many(hashes)
    }
}

fn hydrate_node_recursive(
    node: &Arc<ProtoNode>,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
) -> Result<Arc<ProtoNode>, ArcError> {
    let mut fields = BTreeMap::new();
    for (&k, v) in node.fields() {
        fields.insert(
            k,
            hydrate_value_recursive(v, alg, store, opts, chunk_config, node.mode())?,
        );
    }
    Ok(Arc::new(ProtoNode::with_chunk_config(
        node.kind(),
        node.mode(),
        fields,
        node.unknown().to_vec(),
        chunk_config,
    )?))
}

fn hydrate_value_recursive(
    val: &FieldValue,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
    mode: RedactionMode,
) -> Result<FieldValue, ArcError> {
    let alg_id = alg.algorithm_id();
    match val {
        FieldValue::Message(NodeRef::Cold(cold)) => {
            let target = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            let child = ProtoArc::from_cold_with_alg_and_config(
                target,
                alg,
                store,
                opts,
                chunk_config,
                mode,
            )?;
            Ok(FieldValue::Message(NodeRef::Hot(hydrate_node_recursive(
                child.root(),
                alg,
                store,
                opts,
                chunk_config,
            )?)))
        }
        FieldValue::Message(NodeRef::Hot(child)) => Ok(FieldValue::Message(NodeRef::Hot(
            hydrate_node_recursive(child, alg, store, opts, chunk_config)?,
        ))),
        FieldValue::ColdBytes(cold) => {
            let target = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            Ok(FieldValue::Bytes(crate::store::hydrate_bytes_from_store(
                target, alg, store, opts,
            )?))
        }
        FieldValue::ColdString(cold) => {
            let target = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            Ok(FieldValue::String(crate::store::hydrate_string_from_store(
                target, alg, store, opts,
            )?))
        }
        FieldValue::Repeated(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(hydrate_value_recursive(
                    item,
                    alg,
                    store,
                    opts,
                    chunk_config,
                    mode,
                )?);
            }
            Ok(FieldValue::repeated(out))
        }
        FieldValue::ColdRepeated(cold) => {
            let (items, _) = hydrate_list_from_store(cold, alg, store, opts, mode)?;
            let mut out = Vec::with_capacity(items.len());
            for item in &items {
                out.push(hydrate_value_recursive(
                    item,
                    alg,
                    store,
                    opts,
                    chunk_config,
                    mode,
                )?);
            }
            Ok(FieldValue::repeated(out))
        }
        FieldValue::Map(entries) => {
            let mut out = BTreeMap::new();
            for (k, v) in entries.iter() {
                out.insert(
                    k.clone(),
                    hydrate_value_recursive(v, alg, store, opts, chunk_config, mode)?,
                );
            }
            Ok(FieldValue::map(out))
        }
        other => Ok(other.clone()),
    }
}

impl<S: BlockStore + ?Sized> ProtoTree for StoreBackedTree<S> {
    type Error = ArcError;

    #[inline]
    fn get(&self, path: &FieldPath) -> Result<Option<ValueView<'_>>, ArcError> {
        self.get_observed(path, &crate::observer::NoopObserver)
    }

    #[inline]
    fn get_many(&self, paths: &[FieldPath]) -> Result<Vec<Option<ValueView<'_>>>, ArcError> {
        self.get_many_observed(paths, &crate::observer::NoopObserver)
    }

    #[inline]
    fn fork(&self, diff: &FieldDiff) -> Result<Self, ArcError> {
        self.fork_observed(diff, &crate::observer::NoopObserver)
    }
}

impl<S: BlockStore + ?Sized> crate::observer::ObservableTree for StoreBackedTree<S> {
    #[inline]
    fn get_observed(
        &self,
        path: &FieldPath,
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Option<ValueView<'_>>, ArcError> {
        StoreBackedTree::get_observed(self, path, observer)
    }

    #[inline]
    fn get_many_observed(
        &self,
        paths: &[FieldPath],
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Vec<Option<ValueView<'_>>>, ArcError> {
        StoreBackedTree::get_many_observed(self, paths, observer)
    }

    #[inline]
    fn fork_observed(
        &self,
        diff: &FieldDiff,
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Self, ArcError> {
        StoreBackedTree::fork_observed(self, diff, observer)
    }
}

impl<S: BlockStore + ?Sized> RootedTree for StoreBackedTree<S> {
    type Error = ArcError;

    /// The stored root when `alg` is the stored algorithm. A root under another algorithm
    /// hydrates the whole tree from the store and hashes it (`O(tree)` block reads); the cost
    /// is measured by the `redaction_mode_cost` ignored test.
    fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        if alg.algorithm_id() == self.root.algorithm_id() {
            return Ok(self.root);
        }
        let root_alg = self.alg_for_root()?;
        let arc = ProtoArc::from_cold_with_alg_and_config(
            self.root,
            root_alg,
            &*self.store,
            &self.opts,
            self.chunk_config,
            self.mode,
        )?;
        let full = hydrate_node_recursive(
            arc.root(),
            root_alg,
            &*self.store,
            &self.opts,
            self.chunk_config,
        )?;
        full.hash_for(alg)
    }
}

impl<S: BlockStore + ?Sized> ProvableTree for StoreBackedTree<S> {
    fn prove_with(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
    ) -> Result<FieldProof<TreeHash>, ArcError> {
        let arc = self.load_sparse(std::iter::once(path), alg)?;
        arc.prove_with(path, alg)
    }

    fn prove_map_absence(
        &self,
        path_to_map: &FieldPath,
        target_key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<MapFieldAbsenceProof<TreeHash>, ArcError> {
        let arc = self.load_sparse(std::iter::once(path_to_map), alg)?;
        arc.prove_map_absence(path_to_map, target_key, alg)
    }

    fn witness_update(
        &self,
        path: &FieldPath,
        op: &EditOp,
        alg: &dyn HasherAlg,
    ) -> Result<UpdateWitness<TreeHash>, ArcError> {
        let arc = self.load_sparse(std::iter::once(path), alg)?;
        arc.witness_update(path, op, alg)
    }

    fn witness_batch(
        &self,
        diff: &FieldDiff,
        alg: &dyn HasherAlg,
    ) -> Result<WitnessNode<TreeHash>, ArcError> {
        let paths: Vec<&FieldPath> = diff.edits().iter().map(|e| &e.path).collect();
        let arc = self.load_sparse(paths, alg)?;
        arc.witness_batch(diff, alg)
    }
}

impl<S: BlockStore + ?Sized> ColdTree for StoreBackedTree<S> {
    fn dehydrate_with(
        &self,
        algs: &[&dyn HasherAlg],
        store: &(impl BlockStore + ?Sized),
    ) -> Result<BTreeMap<AlgorithmId, TreeHash>, ArcError> {
        let root_alg = self.alg_for_root()?;
        let arc = ProtoArc::from_cold_with_alg_and_config(
            self.root,
            root_alg,
            &*self.store,
            &self.opts,
            self.chunk_config,
            self.mode,
        )?;
        let full = hydrate_node_recursive(
            arc.root(),
            root_alg,
            &*self.store,
            &self.opts,
            self.chunk_config,
        )?;
        ProtoArc::from_node(full).dehydrate_with(algs, store)
    }

    fn from_cold_with_alg_and_config(
        _root: TreeHash,
        _alg: &dyn HasherAlg,
        _store: &(impl BlockStore + ?Sized),
        _opts: &DecodeOptions,
        _chunk_config: ChunkTreeConfig,
        _mode: RedactionMode,
    ) -> Result<Self, ArcError> {
        Err(ArcError::Store(
            "use StoreBackedTree::new(root, Arc<S>, opts, chunk_config, mode) directly so the handle owns its backing store and profile config"
                .into(),
        ))
    }

    fn hydrate_path_with_alg_and_config(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
        _store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        let arc = ProtoArc::from_cold_with_alg_and_config(
            self.root,
            alg,
            &*self.store,
            opts,
            chunk_config,
            self.mode,
        )?;
        let hydrated =
            arc.hydrate_path_with_alg_and_config(path, alg, &*self.store, opts, chunk_config)?;
        let root = dehydrate_node_with(hydrated.root(), alg, &*self.store)?;
        Ok(Self {
            root,
            store: Arc::clone(&self.store),
            opts: *opts,
            chunk_config,
            mode: self.mode,
            node_cache: self.node_cache.clone(),
        })
    }
}
