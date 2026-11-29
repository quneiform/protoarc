use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_rule::{
    AlgorithmId, Blake3Alg, ChunkTreeConfig, FieldProof, HasherAlg, MapFieldAbsenceProof, MapKey,
    RedactionMode, Sha256Alg, TreeHash, UpdateWitness, WitnessNode,
};

use crate::diff::{EditOp, FieldDiff};
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode, require_exact};
use crate::path::{FieldPath, PathStep, Subscript};
use crate::store::{BlockStore, DecodeOptions, dehydrate_node_with, hydrate_list_from_store};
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
}

impl<S: BlockStore + ?Sized> Clone for StoreBackedTree<S> {
    fn clone(&self) -> Self {
        Self {
            root: self.root,
            store: Arc::clone(&self.store),
            opts: self.opts,
            chunk_config: self.chunk_config,
            mode: self.mode,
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
        })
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
        static BLAKE3: Blake3Alg = Blake3Alg::new();
        match self.root.algorithm_id() {
            AlgorithmId::SHA256 => Ok(&SHA256),
            AlgorithmId::BLAKE3 => Ok(&BLAKE3),
            other => Err(ArcError::MissingAlgorithmHash { algorithm: other }),
        }
    }

    fn load_sparse<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a FieldPath>,
        alg: &dyn HasherAlg,
    ) -> Result<ProtoArc, ArcError> {
        let mut arc = ProtoArc::from_cold_with_alg_and_config(
            self.root,
            alg,
            &*self.store,
            &self.opts,
            self.chunk_config,
            self.mode,
        )?;
        for path in paths {
            if !path.is_empty() {
                arc = arc.hydrate_path_with_alg_and_config(
                    path,
                    alg,
                    &*self.store,
                    &self.opts,
                    self.chunk_config,
                )?;
            }
        }
        Ok(arc)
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

    fn get(&self, path: &FieldPath) -> Result<Option<ValueView<'_>>, ArcError> {
        // Refuse a wildcard or range before any block is read.
        require_exact(path)?;
        let alg = self.alg_for_root()?;
        let arc = self.load_sparse(std::iter::once(path), alg)?;
        Ok(arc
            .get(path)?
            .map(|fv| ValueView::from_field_value(fv).into_owned()))
    }

    fn get_many(&self, paths: &[FieldPath]) -> Result<Vec<Option<ValueView<'_>>>, ArcError> {
        for path in paths {
            require_exact(path)?;
        }
        let alg = self.alg_for_root()?;
        let arc = self.load_sparse(paths.iter(), alg)?;
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            out.push(
                arc.get(path)?
                    .map(|fv| ValueView::from_field_value(fv).into_owned()),
            );
        }
        Ok(out)
    }

    fn fork(&self, diff: &FieldDiff) -> Result<Self, ArcError> {
        if diff.is_empty() {
            return Ok(self.clone());
        }
        for edit in diff.edits() {
            require_exact(&edit.path)?;
        }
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
        let arc = self.load_sparse(parent_paths.iter(), alg)?;
        let forked = arc.fork(diff)?;
        let new_root = dehydrate_node_with(forked.root(), alg, &*self.store)?;
        Ok(Self {
            root: new_root,
            store: Arc::clone(&self.store),
            opts: self.opts,
            chunk_config: self.chunk_config,
            mode: self.mode,
        })
    }
}

impl<S: BlockStore + ?Sized> RootedTree for StoreBackedTree<S> {
    type Error = ArcError;

    /// The stored root when `alg` is the stored algorithm. A root under another algorithm
    /// hydrates the whole tree from the store and hashes it (`O(tree)` block reads); the cost
    /// is recorded with `E5.A5` (g) in core/E5.1.1's effort.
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
        })
    }
}
