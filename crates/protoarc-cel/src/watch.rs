//! Pure synchronous 2-stage CEL selection watcher over [`ProtoArc`] diffs and transitions.
//!
//! Combines [`WatchSet`] (stage 1: $O(|\text{diff}| \cdot \text{depth})$ path-trie pre-filter)
//! with [`CelProgram`] + [`CelEvalCache`] (stage 2: evaluate only watches whose trigger paths
//! were touched, emitting [`CelWatchEvent`] only when the CEL output actually changes).
//!
//! Async notification channels, fan-out queues, and backpressure live in higher layers (e.g.,
//! a host or Frontier runtime) rather than inside `protoarc`.

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa_descriptor::{DescriptorPool, MessageIndex};
use cel_core::{EvalError, Value as CelValue};
use protoarc_tree::{FieldDiff, FieldPath, ProtoArc, WatchId, WatchSet};

use crate::arc_value::{CelEvalCache, CelProgram, ProtoArcMessageValue};

/// Result emitted when a watched CEL expression's evaluated output changes across an edit.
#[derive(Debug, Clone)]
pub struct CelWatchEvent {
    pub id: WatchId,
    pub before: CelValue,
    pub after: CelValue,
}

struct RegisteredCelWatch {
    expr_id: u64,
    program: CelProgram,
}

/// Pure synchronous 2-stage CEL watch registry (`FieldPath` trie filter + cached CEL eval).
pub struct CelWatchSet {
    path_index: WatchSet,
    watches: BTreeMap<WatchId, RegisteredCelWatch>,
    cache: CelEvalCache,
    var_name: String,
    pool: Arc<DescriptorPool>,
    msg_idx: MessageIndex,
}

impl CelWatchSet {
    /// Create a new [`CelWatchSet`] bound to a descriptor pool, target message, CEL variable name
    /// (e.g. `"msg"`), and cache capacity.
    pub fn new(
        pool: Arc<DescriptorPool>,
        msg_idx: MessageIndex,
        var_name: impl Into<String>,
        cache_entries: usize,
    ) -> Self {
        Self {
            path_index: WatchSet::new(),
            watches: BTreeMap::new(),
            cache: CelEvalCache::new(cache_entries.max(64)),
            var_name: var_name.into(),
            pool,
            msg_idx,
        }
    }

    /// Number of registered CEL watches.
    pub fn len(&self) -> usize {
        self.watches.len()
    }

    /// Returns `true` if no CEL watches are registered.
    pub fn is_empty(&self) -> bool {
        self.watches.is_empty()
    }

    /// Register a CEL watch keyed by `id`, triggered only when `trigger_paths` intersect an edit.
    pub fn watch_cel(&mut self, id: WatchId, trigger_paths: Vec<FieldPath>, program: CelProgram) {
        self.path_index.watch(id, trigger_paths);
        self.watches.insert(
            id,
            RegisteredCelWatch {
                expr_id: id.0,
                program,
            },
        );
    }

    /// Remove a registered CEL watch.
    pub fn unwatch(&mut self, id: WatchId) -> bool {
        self.path_index.unwatch(id);
        self.watches.remove(&id).is_some()
    }

    /// Access underlying [`CelEvalCache`] statistics.
    pub fn cache(&self) -> &CelEvalCache {
        &self.cache
    }

    /// Evaluate only the CEL watches whose trigger paths intersect `diff`, returning events
    /// for watches whose CEL output actually changed between `before` and `after`.
    pub fn eval_diff(
        &self,
        diff: &FieldDiff,
        before: &ProtoArc,
        after: &ProtoArc,
    ) -> Result<Vec<CelWatchEvent>, EvalError> {
        let candidates = self.path_index.match_diff(diff);
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        self.eval_candidates(&candidates, before, after)
    }

    /// Diff-free variant: uses `Arc::ptr_eq`/`TreeHash` to filter changed trigger paths, then
    /// evaluates CEL only for those watches.
    pub fn eval_transition(
        &self,
        before: &ProtoArc,
        after: &ProtoArc,
    ) -> Result<Vec<CelWatchEvent>, EvalError> {
        let candidates = self.path_index.match_transition(before, after);
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        self.eval_candidates(&candidates, before, after)
    }

    fn eval_candidates(
        &self,
        candidates: &[WatchId],
        before: &ProtoArc,
        after: &ProtoArc,
    ) -> Result<Vec<CelWatchEvent>, EvalError> {
        let before_root = before.root().tree_hash();
        let after_root = after.root().tree_hash();
        let before_val =
            ProtoArcMessageValue::new(before.clone(), Arc::clone(&self.pool), self.msg_idx)
                .into_cel_value();
        let after_val =
            ProtoArcMessageValue::new(after.clone(), Arc::clone(&self.pool), self.msg_idx)
                .into_cel_value();
        let mut events = Vec::new();

        for &id in candidates {
            let Some(reg) = self.watches.get(&id) else {
                continue;
            };
            let bv = reg.program.eval_cached(
                before_root,
                reg.expr_id,
                &[(self.var_name.as_str(), before_val.clone())],
                &self.cache,
            )?;
            let av = reg.program.eval_cached(
                after_root,
                reg.expr_id,
                &[(self.var_name.as_str(), after_val.clone())],
                &self.cache,
            )?;
            if bv != av {
                events.push(CelWatchEvent {
                    id,
                    before: bv,
                    after: av,
                });
            }
        }
        Ok(events)
    }
}
