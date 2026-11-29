//! The commitment format v2 → v3 migration (core/E5.1.2, E5.A14).
//!
//! [`migrate_v2_to_v3`] walks a format v2 store from the roots it is given, verifies every v2
//! block under the v2 tags, rebuilds each value under format v3 and writes the v3 blocks into
//! a destination store, returning the old-root → new-root map a consumer uses to rewrite the
//! tree hashes it keeps. The destination may be the source store itself (v3 blocks have other
//! hashes and magics than v2 blocks, so both live side by side); a sealed slab directory opened
//! with `MmapSealedStore::open` is migrated in place that way.
//!
//! The format v2 reader is the private `v2` module below and nothing else in protoarc reads
//! format v2: every other reader refuses a v2 block by its magic. It goes when no supported
//! consumer holds v2 stores (`core/E5.F7`).
//!
//! The migrated tree is the tree format v3 builds from the same values with the same hash
//! algorithm and chunk configuration: lists longer than the inline threshold become list
//! collections, every block gets its v3 magic and every digest its v3 domain tag. Stored
//! blocks do not record their chunk configuration, so the caller names it, and a v2 block
//! that contradicts it is refused rather than rebuilt into another tree: an inline value
//! longer than the inline threshold, a chunked value not longer than it, or a chunk tree whose
//! leaf lengths or fan-out are not the layout the configuration gives for its length.

mod v2;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use protoarc_rule::{ChunkTreeConfig, DecodedValue, HasherAlg, RedactionMode, RuleError, TreeHash};
use thiserror::Error;

use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode};
use crate::store::{BlockStore, DEFAULT_MAX_DECODE_DEPTH};
use crate::value::FieldValue;

/// Why a migration stopped. Nothing is reported for a root until every block below it has
/// been read; v3 blocks written before the failure stay in the destination (they are
/// content-addressed, so a later run reuses them).
#[non_exhaustive]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MigrateError {
    #[error("block {0} not found in the v2 store")]
    MissingBlock(TreeHash),
    /// The block is not a format v2 block of the kind the walk expected there (a v3 block, a
    /// block of another kind, or an unknown magic).
    #[error("block {hash} is not a format v2 block of the expected kind")]
    NotV2 { hash: TreeHash },
    #[error("v2 block {hash} does not match its digest under the v2 tags")]
    Corrupt { hash: TreeHash },
    #[error("v2 block {hash} does not decode: {source}")]
    Decode { hash: TreeHash, source: RuleError },
    #[error("v2 block {hash} is malformed: {reason}")]
    Malformed {
        hash: TreeHash,
        reason: &'static str,
    },
    /// A value's inline or chunked form, or a chunk tree's leaf lengths or fan-out, contradict
    /// the chunk configuration named.
    #[error("v2 block {hash} was not built with the chunk configuration named: {reason}")]
    ChunkConfig {
        hash: TreeHash,
        reason: &'static str,
    },
    #[error("root {got} is not under the algorithm named ({expected})")]
    AlgorithmMismatch {
        expected: protoarc_rule::AlgorithmId,
        got: TreeHash,
    },
    #[error("v2 tree is deeper than {limit} levels")]
    TooDeep { limit: usize },
    #[error("store error: {0}")]
    Store(String),
    #[error("building the v3 tree failed: {0}")]
    Build(#[from] ArcError),
}

/// Migrate the format v2 trees rooted at `roots` in `src` to format v3 in `dst`, under `alg`
/// and `chunk_config` (the algorithm and chunk configuration the v2 trees were built with),
/// and return the old-root → new-root map, one entry per distinct root.
///
/// Every v2 block read is verified under the v2 tags. Subtrees shared between roots, or within
/// one, are migrated once. `src` and `dst` may be the same store.
pub fn migrate_v2_to_v3<S, D>(
    src: &S,
    dst: &D,
    roots: &[TreeHash],
    alg: &dyn HasherAlg,
    chunk_config: ChunkTreeConfig,
) -> Result<BTreeMap<TreeHash, TreeHash>, MigrateError>
where
    S: BlockStore + ?Sized,
    D: BlockStore + ?Sized,
{
    chunk_config.validate().map_err(ArcError::from)?;
    let mut walk = Walk {
        src,
        dst,
        alg,
        cfg: chunk_config,
        done: HashMap::new(),
    };
    let mut map = BTreeMap::new();
    for &root in roots {
        if root.algorithm_id() != alg.algorithm_id() {
            return Err(MigrateError::AlgorithmMismatch {
                expected: alg.algorithm_id(),
                got: root,
            });
        }
        let new = walk.node(root, 0)?;
        map.insert(root, new);
    }
    Ok(map)
}

struct Walk<'a, S: ?Sized, D: ?Sized> {
    src: &'a S,
    dst: &'a D,
    alg: &'a dyn HasherAlg,
    cfg: ChunkTreeConfig,
    /// v2 node hash → v3 node hash, for nodes already written to `dst`.
    done: HashMap<TreeHash, TreeHash>,
}

const MAX_DEPTH: usize = DEFAULT_MAX_DECODE_DEPTH;

impl<S: BlockStore + ?Sized, D: BlockStore + ?Sized> Walk<'_, S, D> {
    fn v2_hash(&self, digest: [u8; 32]) -> TreeHash {
        TreeHash::with_algorithm_id(self.alg.algorithm_id(), digest)
    }

    /// Migrate the v2 node `hash` and everything below it; return its v3 hash.
    fn node(&mut self, hash: TreeHash, depth: usize) -> Result<TreeHash, MigrateError> {
        if let Some(&new) = self.done.get(&hash) {
            return Ok(new);
        }
        if depth >= MAX_DEPTH {
            return Err(MigrateError::TooDeep { limit: MAX_DEPTH });
        }
        let decoded = v2::read_node(self.src, hash, self.alg, Some(MAX_DEPTH))?;
        let mut fields = BTreeMap::new();
        for (number, value) in decoded.fields {
            fields.insert(number, self.value(hash, value, depth)?);
        }
        // Format v2 had no redaction modes; a migrated tree is mode NONE, v3's v2-equivalent.
        let node = ProtoNode::with_chunk_config(
            decoded.kind,
            RedactionMode::None,
            fields,
            decoded.unknown,
            self.cfg,
        )?;
        let roots = ProtoArc::from_node(Arc::new(node)).dehydrate_with(&[self.alg], self.dst)?;
        let new = roots[&self.alg.algorithm_id()];
        self.done.insert(hash, new);
        Ok(new)
    }

    /// The v3 field value of a decoded v2 value found in node `parent`.
    fn value(
        &mut self,
        parent: TreeHash,
        value: DecodedValue,
        depth: usize,
    ) -> Result<FieldValue, MigrateError> {
        let threshold = self.cfg.inline_bytes_threshold;
        let inline_too_long = MigrateError::ChunkConfig {
            hash: parent,
            reason: "an inline value is longer than the inline threshold",
        };
        let chunked_too_short = MigrateError::ChunkConfig {
            hash: parent,
            reason: "a chunked value is not longer than the inline threshold",
        };
        Ok(match value {
            DecodedValue::Scalar(s) => FieldValue::Scalar(s),
            DecodedValue::BytesInline(b) => {
                if b.len() > threshold {
                    return Err(inline_too_long);
                }
                FieldValue::from_bytes(b.into())
            }
            DecodedValue::StringInline(s) => {
                if s.len() > threshold {
                    return Err(inline_too_long);
                }
                FieldValue::string(s)
            }
            DecodedValue::BytesTree(d) => {
                let bytes = v2::read_chunk_tree(
                    self.src,
                    self.v2_hash(d),
                    false,
                    self.alg,
                    &self.cfg,
                    Some(MAX_DEPTH),
                )?;
                if bytes.len() <= threshold {
                    return Err(chunked_too_short);
                }
                FieldValue::from_bytes(bytes.into())
            }
            DecodedValue::StringTree(d) => {
                let root = self.v2_hash(d);
                let bytes = v2::read_chunk_tree(
                    self.src,
                    root,
                    true,
                    self.alg,
                    &self.cfg,
                    Some(MAX_DEPTH),
                )?;
                if bytes.len() <= threshold {
                    return Err(chunked_too_short);
                }
                let s = String::from_utf8(bytes).map_err(|_| MigrateError::Malformed {
                    hash: root,
                    reason: "a chunked string is not UTF-8",
                })?;
                FieldValue::string(s)
            }
            DecodedValue::Message(d) => {
                let new = self.node(self.v2_hash(d), depth + 1)?;
                FieldValue::Message(NodeRef::cold(new))
            }
            DecodedValue::Repeated(items) => FieldValue::repeated(
                items
                    .into_iter()
                    .map(|v| self.value(parent, v, depth))
                    .collect::<Result<_, _>>()?,
            ),
            DecodedValue::Map(entries) => FieldValue::map(
                entries
                    .into_iter()
                    .map(|(k, v)| Ok((k, self.value(parent, v, depth)?)))
                    .collect::<Result<_, MigrateError>>()?,
            ),
            // The v2 reader refuses a 0x10 value, so no collection reaches here, and format
            // v2 has no other value kind.
            _ => {
                return Err(MigrateError::Decode {
                    hash: parent,
                    source: RuleError::InvalidFieldKindTag(0x10),
                });
            }
        })
    }
}
