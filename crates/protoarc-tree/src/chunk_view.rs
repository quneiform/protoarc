// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-copy reads of a dehydrated `ProtoArc` tree out of chunks a caller already holds.
//!
//! A [`ChunkReader`] lends stored blocks by hash. [`ColdView`] opens a tree root from one,
//! walks message paths by decoding only the node blocks it passes through (and, for an
//! element of a list collection, only the collection blocks from its root to that element's
//! leaf), and returns large `bytes`/`string` values as slices borrowed straight from the
//! reader: no copy of the value is ever made. [`TreeDesc`] names the hash algorithm and chunk configuration a tree was
//! built with, since stored blocks do not carry them.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use protoarc_rule::{
    AlgorithmId, BlockKind, ByteSink as _, ChunkTreeConfig, CollectionShape, HasherAlg, LeafKind,
    PROFILE_TAIL_MAX_LEN, ProtoArcProfile, RedactionMode, RuleError, Sha256Alg, SliceSink,
    TreeHash, decode_hidden_chunk_body, decode_list_chunk_body, decode_list_node_body,
    decode_list_root_body, encode_profile_tail_into, hash_list_chunk_body, hidden_chunk_key,
    varint,
};
use thiserror::Error;

use crate::node::ColdRef;
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode, require_exact};
use crate::path::{FieldPath, PathStep, Subscript};
use crate::store::{
    BlockStore, CHUNK_LEAF_MAGIC, DecodeOptions, StoreError, decode_error, expect_block,
    field_value_from_decoded,
};
use crate::value::{ColdCollection, FieldValue, Stub, StubKind};

/// Lends stored blocks by content hash without copying them.
///
/// The returned slice must stay valid and unchanged for as long as the reader is borrowed.
pub trait ChunkReader {
    /// Borrow the stored block for `hash`, or `None` when the reader does not hold it or
    /// refuses to lend it.
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]>;
}

impl<R: ChunkReader + ?Sized> ChunkReader for &R {
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
        (**self).read_chunk(hash)
    }
}

/// Errors from [`ColdView`], [`TreeDesc`] and [`borrow_contiguous`].
#[non_exhaustive]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ViewError {
    #[error("chunk {0} is not held by the reader")]
    MissingChunk(TreeHash),
    #[error("corrupt chunk: expected {expected}, got {actual}")]
    Corrupt {
        expected: TreeHash,
        actual: TreeHash,
    },
    #[error("malformed chunk: {0}")]
    Malformed(&'static str),
    #[error("value {0} spans more than one chunk leaf; it cannot be borrowed as one slice")]
    NotContiguous(TreeHash),
    #[error("bad tree descriptor: {0}")]
    BadDesc(&'static str),
    #[error("hash algorithm {0} is not supported by ColdView")]
    UnsupportedAlgorithm(AlgorithmId),
    #[error("field {field_number} does not hold {expected}")]
    WrongKind {
        field_number: u32,
        expected: &'static str,
    },
    #[error("{0}")]
    Arc(#[from] ArcError),
}

/// Leading magic of an encoded [`TreeDesc`].
pub const TREE_DESC_MAGIC: &[u8; 4] = b"PATD";
/// Encoding version written after [`TREE_DESC_MAGIC`]: version 2 describes a commitment
/// format v3 tree with inline maps (`PARC3` v1).
pub const TREE_DESC_VERSION: u8 = 2;
/// Encoding version for `PATD` v3, extending `PATD` v2 with a [`protoarc_rule::MapScheme`]
/// tail (`PARC3` v2).
pub const TREE_DESC_VERSION_V3: u8 = 3;
/// Longest encoding [`TreeDesc::encode`] produces (including optional `PATD` v3 map scheme tail).
pub const TREE_DESC_MAX_LEN: usize = 4 + 1 + 1 + PROFILE_TAIL_MAX_LEN + 11;

/// The hash algorithm, redaction mode and chunk configuration a dehydrated tree was built
/// with.
///
/// ```text
/// desc := "PATD" | u8 version (2) | u8 algorithm_id | u8 redaction_mode
///         | varint inline_bytes_threshold | varint chunk_size | varint arity
///         | varint list_threshold | varint list_chunk_size
/// ```
///
/// `redaction_mode` is `RedactionMode as u8` (`0` = `NONE`, `1` = `PLAIN_HASH`).
/// A view opened with a descriptor whose mode differs from the root block's is refused.
///
/// The list collection threshold and chunk size are format v3 constants
/// ([`crate::COLLECTION_THRESHOLD`], [`crate::COLLECTION_CHUNK_SIZE`]), so they are written but not carried
/// in the struct; decoding refuses any other value, and refuses version 1, which describes a
/// format v2 tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeDesc {
    pub algorithm: AlgorithmId,
    pub mode: RedactionMode,
    pub chunk_config: ChunkTreeConfig,
    pub map_scheme: protoarc_rule::MapScheme,
}

impl TreeDesc {
    /// A SHA-256 descriptor for a tree of redaction `mode` built with `chunk_config` (`PATD` v2).
    pub const fn sha256(mode: RedactionMode, chunk_config: ChunkTreeConfig) -> Self {
        Self {
            algorithm: AlgorithmId::SHA256,
            mode,
            chunk_config,
            map_scheme: protoarc_rule::MapScheme::Inline,
        }
    }

    /// Return a copy of this descriptor with the given [`protoarc_rule::MapScheme`].
    pub const fn with_map_scheme(mut self, map_scheme: protoarc_rule::MapScheme) -> Self {
        self.map_scheme = map_scheme;
        self
    }

    /// Wire version (`2` for [`protoarc_rule::MapScheme::Inline`], `3` for `Radix16V1`).
    pub const fn version(&self) -> u8 {
        match self.map_scheme {
            protoarc_rule::MapScheme::Inline => TREE_DESC_VERSION,
            protoarc_rule::MapScheme::Radix16V1 { .. } => TREE_DESC_VERSION_V3,
        }
    }

    /// Canonical bytes of this descriptor (at most [`TREE_DESC_MAX_LEN`]).
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = [0u8; TREE_DESC_MAX_LEN];
        let mut sink = SliceSink::new(&mut buf);
        sink.write(TREE_DESC_MAGIC)
            .expect("TREE_DESC_MAX_LEN fits magic");
        sink.write(&[self.version(), self.algorithm.as_u8()])
            .expect("TREE_DESC_MAX_LEN fits header");
        encode_profile_tail_into(self.mode, self.chunk_config, &mut sink)
            .expect("TREE_DESC_MAX_LEN fits any valid or invalid ChunkTreeConfig tail");
        if self.map_scheme != protoarc_rule::MapScheme::Inline {
            protoarc_rule::encode_map_scheme_tail_into(self.map_scheme, &mut sink)
                .expect("TREE_DESC_MAX_LEN fits MapScheme tail");
        }
        sink.written().to_vec()
    }

    /// Decode canonical descriptor bytes (`PATD` v2 or v3), refusing trailing bytes and invalid
    /// configurations.
    pub fn decode(bytes: &[u8]) -> Result<Self, ViewError> {
        let rest = bytes
            .strip_prefix(TREE_DESC_MAGIC.as_slice())
            .ok_or(ViewError::BadDesc("magic"))?;
        let (&version, rest) = rest.split_first().ok_or(ViewError::BadDesc("truncated"))?;
        if version == 1 {
            return Err(ViewError::BadDesc(
                "version 1 describes a commitment format v2 tree; this reader reads format v3",
            ));
        }
        if version != TREE_DESC_VERSION && version != TREE_DESC_VERSION_V3 {
            return Err(ViewError::BadDesc("version"));
        }
        let (&alg, rest) = rest.split_first().ok_or(ViewError::BadDesc("truncated"))?;
        let algorithm = AlgorithmId::from_u8(alg).map_err(|_| ViewError::BadDesc("algorithm"))?;
        let map_err = |e: RuleError| match e {
            RuleError::UnexpectedEof => ViewError::BadDesc("truncated"),
            RuleError::InvalidProfile("unknown redaction mode") => {
                ViewError::BadDesc("redaction mode")
            }
            RuleError::InvalidProfile("unknown map scheme tag") => {
                ViewError::BadDesc("unknown map scheme")
            }
            RuleError::InvalidProfile(_) => {
                ViewError::BadDesc("list collection threshold or chunk size is not format v3's")
            }
            RuleError::NonCanonicalVarint | RuleError::LengthOverflow => {
                ViewError::BadDesc("varint")
            }
            RuleError::TrailingBytes => ViewError::BadDesc("trailing bytes"),
            RuleError::InvalidChunkConfig => ViewError::BadDesc("chunk configuration"),
            _ => ViewError::BadDesc("profile parameters"),
        };
        let mut cur = rest;
        let (mode, chunk_config) =
            protoarc_rule::decode_profile_tail_prefix(&mut cur).map_err(map_err)?;
        let map_scheme = if version == TREE_DESC_VERSION_V3 {
            protoarc_rule::decode_map_scheme_tail_prefix(&mut cur).map_err(map_err)?
        } else {
            protoarc_rule::MapScheme::Inline
        };
        if !cur.is_empty() {
            return Err(ViewError::BadDesc("trailing bytes"));
        }
        Ok(Self {
            algorithm,
            mode,
            chunk_config,
            map_scheme,
        })
    }

    /// Derive the single-algorithm [`TreeDesc`] for `algorithm` from a [`ProtoArcProfile`].
    pub fn from_profile(
        profile: &ProtoArcProfile,
        algorithm: AlgorithmId,
    ) -> Result<Self, ViewError> {
        if !profile.contains_algorithm(algorithm) {
            return Err(ViewError::BadDesc("algorithm not declared in profile"));
        }
        Ok(Self {
            algorithm,
            mode: profile.mode(),
            chunk_config: profile.chunk_config(),
            map_scheme: profile.map_scheme(),
        })
    }

    /// Lift this single-algorithm [`TreeDesc`] into a single-algorithm [`ProtoArcProfile`].
    ///
    /// Note: any [`RuleError`] from [`ProtoArcProfile::new`] (for example, an invalid
    /// `chunk_config`) is collapsed into `ViewError::BadDesc("profile parameters")`.
    pub fn to_profile(self) -> Result<ProtoArcProfile, ViewError> {
        ProtoArcProfile::new(&[self.algorithm], self.mode, self.chunk_config)
            .map(|p| p.with_map_scheme(self.map_scheme))
            .map_err(|_| ViewError::BadDesc("profile parameters"))
    }
}

fn split_magic<'a>(block: &'a [u8], magic: &[u8; 4]) -> Option<&'a [u8]> {
    block.strip_prefix(magic.as_slice())
}

/// Parse a chunk root block: the value's total length and its inner tree root.
fn chunk_root<R: ChunkReader + ?Sized>(
    reader: &R,
    target: TreeHash,
) -> Result<(usize, TreeHash), ViewError> {
    let root = reader
        .read_chunk(&target)
        .ok_or(ViewError::MissingChunk(target))?;
    let mut cur = expect_block(root, BlockKind::ByteChunkRoot)?;
    let total_len =
        varint::read_varint_usize(&mut cur).map_err(|_| ViewError::Malformed("root length"))?;
    let inner: [u8; 32] = cur
        .try_into()
        .map_err(|_| ViewError::Malformed("root payload"))?;
    Ok((
        total_len,
        TreeHash::with_algorithm_id(target.algorithm_id(), inner),
    ))
}

/// Borrow the whole content of the `bytes`/`string` chunk tree rooted at `target` as one slice.
///
/// Succeeds only when the tree has a single leaf (the value fits in one `chunk_size` chunk);
/// otherwise returns [`ViewError::NotContiguous`] rather than assembling a copy. The root and
/// the leaf are both verified against their hashes under `alg`; verification reads the value
/// in place.
pub fn borrow_contiguous<'r, R: ChunkReader + ?Sized>(
    reader: &'r R,
    target: TreeHash,
    is_string: bool,
    alg: &dyn HasherAlg,
) -> Result<&'r [u8], ViewError> {
    let (total_len, inner) = chunk_root(reader, target)?;
    let actual = alg.hash_chunk_root(is_string, total_len, inner);
    if actual != target {
        return Err(ViewError::Corrupt {
            expected: target,
            actual,
        });
    }

    let leaf = reader
        .read_chunk(&inner)
        .ok_or(ViewError::MissingChunk(inner))?;
    let (kind, mut cur) = BlockKind::split(leaf).map_err(decode_error)?;
    match kind {
        BlockKind::ByteChunkLeaf => {}
        BlockKind::ByteChunkNode => return Err(ViewError::NotContiguous(target)),
        _ => return Err(ViewError::Malformed("leaf magic")),
    }
    let len =
        varint::read_varint_usize(&mut cur).map_err(|_| ViewError::Malformed("leaf length"))?;
    if cur.len() != len || len != total_len {
        return Err(ViewError::Malformed("leaf length mismatch"));
    }
    let actual = alg.hash_chunk_leaf(is_string, cur);
    if actual != inner {
        return Err(ViewError::Corrupt {
            expected: inner,
            actual,
        });
    }
    Ok(cur)
}

/// A read-only [`BlockStore`] over a [`ChunkReader`].
///
/// `get` copies the lent block into a `Bytes` buffer, as `BlockStore` requires; use it for node
/// blocks, which are small, and [`borrow_contiguous`] for values. `put` is refused.
#[derive(Debug)]
pub struct ReaderStore<'r, R: ?Sized> {
    reader: &'r R,
}

impl<R: ?Sized> Clone for ReaderStore<'_, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: ?Sized> Copy for ReaderStore<'_, R> {}

impl<'r, R: ChunkReader + ?Sized> ReaderStore<'r, R> {
    pub fn new(reader: &'r R) -> Self {
        Self { reader }
    }
}

impl<R: ChunkReader + ?Sized> BlockStore for ReaderStore<'_, R> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        Ok(self.reader.read_chunk(hash).map(Bytes::copy_from_slice))
    }

    fn put(&self, _hash: TreeHash, _bytes: Bytes) -> Result<(), StoreError> {
        Err("ReaderStore is read-only".into())
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        Ok(self.reader.read_chunk(hash).is_some())
    }
}

/// A `bytes` or `string` value read through a [`ColdView`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewBytes<'r> {
    /// A chunked value borrowed straight from the reader: zero copies.
    Borrowed(&'r [u8]),
    /// An inline `bytes` value held by a decoded node (shared, not copied, on each read).
    Bytes(Bytes),
    /// An inline `string` value held by a decoded node (shared, not copied, on each read).
    Str(Arc<str>),
}

impl ViewBytes<'_> {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            Self::Bytes(b) => b,
            Self::Str(s) => s.as_bytes(),
        }
    }
}

static SHA256: Sha256Alg = Sha256Alg::new();

/// A read-only view of a dehydrated tree, opened from a [`ChunkReader`].
///
/// Opening decodes the root node block. Paths through `Cold` child messages decode those
/// node blocks once and keep them for the life of the view. Chunked values are never
/// decoded into memory: [`ColdView::get_bytes`] borrows them from the reader.
pub struct ColdView<'r, R: ChunkReader + ?Sized> {
    reader: &'r R,
    desc: TreeDesc,
    root_hash: TreeHash,
    root: ProtoArc,
    nodes: HashMap<TreeHash, Arc<ProtoNode>>,
    /// Values verified in this view: chunk-tree root to the address and length of the slice
    /// that was verified. A later read lends without hashing only the same slice.
    verified: HashMap<TreeHash, (usize, usize)>,
}

impl<R: ChunkReader + ?Sized> std::fmt::Debug for ColdView<'_, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColdView")
            .field("desc", &self.desc)
            .field("root_hash", &self.root_hash)
            .field("decoded_children", &self.nodes.len())
            .finish()
    }
}

impl<'r, R: ChunkReader + ?Sized> ColdView<'r, R> {
    /// Open the tree rooted at `root_hash`, verifying the root block under `desc`.
    pub fn open(reader: &'r R, root_hash: TreeHash, desc: TreeDesc) -> Result<Self, ViewError> {
        if desc.algorithm != AlgorithmId::SHA256 {
            return Err(ViewError::UnsupportedAlgorithm(desc.algorithm));
        }
        if root_hash.algorithm_id() != desc.algorithm {
            return Err(ViewError::UnsupportedAlgorithm(root_hash.algorithm_id()));
        }
        let root = ProtoArc::from_cold_with_alg_and_config(
            root_hash,
            &SHA256,
            &ReaderStore::new(reader),
            &DecodeOptions::untrusted(),
            desc.chunk_config,
            desc.mode,
        )?;
        Ok(Self {
            reader,
            desc,
            root_hash,
            root,
            nodes: HashMap::new(),
            verified: HashMap::new(),
        })
    }

    pub fn desc(&self) -> TreeDesc {
        self.desc
    }

    pub fn root_hash(&self) -> TreeHash {
        self.root_hash
    }

    /// The decoded root node; its large values are `ColdBytes`/`ColdString` references.
    pub fn root(&self) -> &ProtoArc {
        &self.root
    }

    pub fn reader(&self) -> &'r R {
        self.reader
    }

    /// A read-only [`BlockStore`] over this view's reader.
    pub fn store(&self) -> ReaderStore<'r, R> {
        ReaderStore::new(self.reader)
    }

    /// The hash algorithm this view verifies under.
    pub fn hasher(&self) -> &'static dyn HasherAlg {
        &SHA256
    }

    fn load_child(&mut self, hash: TreeHash) -> Result<Arc<ProtoNode>, ViewError> {
        if let Some(node) = self.nodes.get(&hash) {
            return Ok(Arc::clone(node));
        }
        let child = ProtoArc::from_cold_with_alg_and_config(
            hash,
            &SHA256,
            &ReaderStore::new(self.reader),
            &DecodeOptions::untrusted(),
            self.desc.chunk_config,
            self.desc.mode,
        )?;
        let node = Arc::clone(child.root());
        self.nodes.insert(hash, Arc::clone(&node));
        Ok(node)
    }

    /// The value at `path`, decoding `Cold` messages along the way. `Ok(None)` when absent.
    ///
    /// The returned value shares its storage with the view (no value bytes are copied);
    /// large values come back as `ColdBytes`/`ColdString`. An element of a list collection
    /// is read by walking the collection's blocks from its root to that element's leaf, each
    /// verified: `height + 2` blocks, never the whole list. A wildcard or range subscript is
    /// refused with [`ArcError::InexactSubscript`] before any chunk is read; `get_bytes`,
    /// `value_len` and `value_hash` go through here.
    pub fn get(&mut self, path: &FieldPath) -> Result<Option<FieldValue>, ViewError> {
        let (last, parents) = path.steps().split_last().ok_or(ArcError::EmptyPath)?;
        require_exact(path)?;
        let mut node = Arc::clone(self.root.root());
        for step in parents {
            let Some(value) = self.select(&node, step)? else {
                return Ok(None);
            };
            node = match value {
                FieldValue::Message(NodeRef::Hot(child)) => child,
                FieldValue::Message(NodeRef::Cold(cold)) => {
                    let hash =
                        cold.get(self.desc.algorithm)
                            .ok_or(ArcError::MissingAlgorithmHash {
                                algorithm: self.desc.algorithm,
                            })?;
                    self.load_child(hash)?
                }
                _ => {
                    return Err(ViewError::WrongKind {
                        field_number: step.field_number,
                        expected: "a message",
                    });
                }
            };
        }
        self.select(&node, last)
    }

    fn select(
        &mut self,
        node: &ProtoNode,
        step: &PathStep,
    ) -> Result<Option<FieldValue>, ViewError> {
        let Some(value) = node.get_field(step.field_number) else {
            return Ok(None);
        };
        Ok(match &step.subscript {
            None => Some(value.clone()),
            Some(Subscript::Index(i)) => match value {
                FieldValue::Repeated(items) => items.get(*i).cloned(),
                FieldValue::ColdRepeated(cold) => self.list_element(cold, *i)?,
                _ => {
                    return Err(ArcError::NotRepeated {
                        field_number: step.field_number,
                    }
                    .into());
                }
            },
            Some(Subscript::Key(k)) => match value {
                FieldValue::Map(entries) => entries.get(k).cloned(),
                _ => {
                    return Err(ArcError::NotAMap {
                        field_number: step.field_number,
                    }
                    .into());
                }
            },
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                return Err(ArcError::inexact(step.field_number, s).into());
            }
        })
    }

    /// Element `index` of a list collection, read from the root down to its leaf.
    fn list_element(
        &mut self,
        cold: &ColdCollection,
        index: usize,
    ) -> Result<Option<FieldValue>, ViewError> {
        if index >= cold.len() {
            return Ok(None);
        }
        let alg = self.desc.algorithm;
        let target = cold
            .get(alg)
            .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg })?;
        let mode = self.desc.mode;
        let block = self
            .reader
            .read_chunk(&target)
            .ok_or(ViewError::MissingChunk(target))?;
        let (kind, len, inner) =
            decode_list_root_body(expect_block(block, BlockKind::collection_root_in(mode))?)
                .map_err(decode_error)?;
        let inner = TreeHash::with_algorithm_id(alg, inner);
        let actual = SHA256
            .hash_list_root(mode, kind, len, inner)
            .map_err(ArcError::from)?;
        if actual != target {
            return Err(ViewError::Corrupt {
                expected: target,
                actual,
            });
        }
        if len != cold.len() {
            return Err(ViewError::Malformed(
                "list collection length differs from its parent's",
            ));
        }
        let shape = CollectionShape::v3(kind, len, mode).map_err(ArcError::from)?;
        let (leaf, offset) = shape.locate(index);
        let mut hash = inner;
        for level in (1..=shape.height()).rev() {
            let node_index = leaf >> (2 * level);
            let position = (leaf >> (2 * (level - 1))) & 3;
            let block = self
                .reader
                .read_chunk(&hash)
                .ok_or(ViewError::MissingChunk(hash))?;
            let children =
                decode_list_node_body(expect_block(block, BlockKind::collection_node_in(mode))?)
                    .map_err(decode_error)?;
            if children.len() != shape.node_children(level, node_index) {
                return Err(ViewError::Malformed(
                    "list collection node has the wrong child count",
                ));
            }
            let children: Vec<TreeHash> = children
                .into_iter()
                .map(|c| TreeHash::with_algorithm_id(alg, c))
                .collect();
            let actual = SHA256.hash_list_node(mode, &children);
            if actual != hash {
                return Err(ViewError::Corrupt {
                    expected: hash,
                    actual,
                });
            }
            hash = children[position];
        }
        match kind {
            LeafKind::Message => Ok(Some(FieldValue::Message(NodeRef::cold(hash)))),
            LeafKind::Values => {
                let Some(block) = self.reader.read_chunk(&hash) else {
                    return self.hidden_chunk(mode, hash).map(Some);
                };
                let body = expect_block(block, BlockKind::collection_chunk_in(mode))?;
                let actual = hash_list_chunk_body(&SHA256, mode, body).map_err(decode_error)?;
                if actual != hash {
                    return Err(ViewError::Corrupt {
                        expected: hash,
                        actual,
                    });
                }
                let mut values =
                    decode_list_chunk_body(body, DecodeOptions::untrusted().max_depth, mode)
                        .map_err(decode_error)?;
                if values.len() != shape.leaf_elements(leaf).1 {
                    return Err(ViewError::Malformed(
                        "list collection chunk has the wrong size",
                    ));
                }
                Ok(Some(field_value_from_decoded(
                    values.swap_remove(offset),
                    alg,
                )))
            }
        }
    }

    /// The chunk stub for the value chunk leaf `hash` the reader does not hold, found by its
    /// hidden chunk marker under mode `PLAIN_HASH` (SPEC §4.4); otherwise the chunk is missing.
    fn hidden_chunk(&self, mode: RedactionMode, hash: TreeHash) -> Result<FieldValue, ViewError> {
        if mode != RedactionMode::PlainHash {
            return Err(ViewError::MissingChunk(hash));
        }
        let marker = self
            .reader
            .read_chunk(&hidden_chunk_key(&SHA256, &hash))
            .ok_or(ViewError::MissingChunk(hash))?;
        let named =
            decode_hidden_chunk_body(expect_block(marker, BlockKind::PlainHashHiddenChunk)?)
                .map_err(decode_error)?;
        let named = TreeHash::with_algorithm_id(hash.algorithm_id(), named);
        if named != hash {
            return Err(ViewError::Corrupt {
                expected: hash,
                actual: named,
            });
        }
        Ok(FieldValue::Stub(Stub::new(
            StubKind::Chunk,
            ColdRef::single(hash),
        )))
    }

    /// The `bytes` or `string` value at `path`. Chunked values are borrowed from the reader
    /// with zero copies. Each slice is hashed the first time this view lends it; a later
    /// read that the reader serves from a different slice is hashed again. Values that span
    /// more than one chunk leaf are refused with [`ViewError::NotContiguous`].
    pub fn get_bytes(&mut self, path: &FieldPath) -> Result<Option<ViewBytes<'r>>, ViewError> {
        let Some(value) = self.get(path)? else {
            return Ok(None);
        };
        let field_number = last_field(path);
        let (cold, is_string) = match value {
            FieldValue::Bytes(b) => return Ok(Some(ViewBytes::Bytes(b))),
            FieldValue::String(s) => return Ok(Some(ViewBytes::Str(s))),
            FieldValue::ColdBytes(c) => (c, false),
            FieldValue::ColdString(c) => (c, true),
            _ => {
                return Err(ViewError::WrongKind {
                    field_number,
                    expected: "bytes or a string",
                });
            }
        };
        let target = cold
            .get(self.desc.algorithm)
            .ok_or(ArcError::MissingAlgorithmHash {
                algorithm: self.desc.algorithm,
            })?;
        // A value verified earlier in this view is lent again without hashing only when the
        // reader lends the very slice that was verified; any other slice is verified afresh.
        if let Some(&verified) = self.verified.get(&target)
            && let Some(slice) = relend(self.reader, target)
            && (slice.as_ptr() as usize, slice.len()) == verified
        {
            return Ok(Some(ViewBytes::Borrowed(slice)));
        }
        let slice = borrow_contiguous(self.reader, target, is_string, &SHA256)?;
        if is_string && std::str::from_utf8(slice).is_err() {
            return Err(ViewError::Malformed("string chunk is not UTF-8"));
        }
        self.verified
            .insert(target, (slice.as_ptr() as usize, slice.len()));
        Ok(Some(ViewBytes::Borrowed(slice)))
    }

    /// The element count of the list or map at `path`, or the byte length of the `bytes` or
    /// `string` value there. A chunked value's length is read from its chunk root block.
    pub fn value_len(&mut self, path: &FieldPath) -> Result<Option<usize>, ViewError> {
        let Some(value) = self.get(path)? else {
            return Ok(None);
        };
        let len = match &value {
            FieldValue::Repeated(items) => items.len(),
            FieldValue::ColdRepeated(cold) => cold.len(),
            FieldValue::Map(entries) => entries.len(),
            FieldValue::Bytes(b) => b.len(),
            FieldValue::String(s) => s.len(),
            FieldValue::ColdBytes(c) | FieldValue::ColdString(c) => {
                let is_string = matches!(value, FieldValue::ColdString(_));
                let target = c
                    .get(self.desc.algorithm)
                    .ok_or(ArcError::MissingAlgorithmHash {
                        algorithm: self.desc.algorithm,
                    })?;
                let (len, inner) = chunk_root(self.reader, target)?;
                let actual = SHA256.hash_chunk_root(is_string, len, inner);
                if actual != target {
                    return Err(ViewError::Corrupt {
                        expected: target,
                        actual,
                    });
                }
                len
            }
            _ => {
                return Err(ViewError::WrongKind {
                    field_number: last_field(path),
                    expected: "a list, a map, bytes or a string",
                });
            }
        };
        Ok(Some(len))
    }

    /// The structural hash of the `bytes`, `string`, message or list collection value at
    /// `path`.
    ///
    /// For a chunked value this is its chunk-tree root hash, and for a list collection its
    /// collection root, both read from the reference without touching the chunks. An inline
    /// list is committed inside its node and has no hash of its own, so it is refused with
    /// [`ViewError::WrongKind`].
    pub fn value_hash(&mut self, path: &FieldPath) -> Result<Option<TreeHash>, ViewError> {
        let Some(value) = self.get(path)? else {
            return Ok(None);
        };
        let alg = self.desc.algorithm;
        let missing = ArcError::MissingAlgorithmHash { algorithm: alg };
        let cfg = &self.desc.chunk_config;
        let hash = match &value {
            FieldValue::ColdBytes(c) | FieldValue::ColdString(c) => c.get(alg).ok_or(missing)?,
            FieldValue::ColdRepeated(c) => c.get(alg).ok_or(missing)?,
            FieldValue::Bytes(b) => {
                protoarc_rule::hash_bytes_leaf(b, cfg).map_err(ArcError::from)?
            }
            FieldValue::String(s) => {
                protoarc_rule::hash_string_leaf(s, cfg).map_err(ArcError::from)?
            }
            FieldValue::Message(r) => r.hash_for(&SHA256)?,
            _ => {
                return Err(ViewError::WrongKind {
                    field_number: last_field(path),
                    expected: "bytes, a string, a message or a list collection",
                });
            }
        };
        Ok(Some(hash))
    }
}

fn last_field(path: &FieldPath) -> u32 {
    path.steps().last().map_or(0, |s| s.field_number)
}

/// The value slice of the single-leaf chunk tree at `target` as the reader lends it now,
/// parsed but not hashed, or `None` when it is not a well-formed single leaf of the length
/// its root states. [`ColdView::get_bytes`] uses it only to compare against a slice it has
/// already verified.
fn relend<R: ChunkReader + ?Sized>(reader: &R, target: TreeHash) -> Option<&[u8]> {
    let (total_len, inner) = chunk_root(reader, target).ok()?;
    let leaf = reader.read_chunk(&inner)?;
    let mut cur = split_magic(leaf, CHUNK_LEAF_MAGIC)?;
    let len = varint::read_varint_usize(&mut cur).ok()?;
    (cur.len() == len && len == total_len).then_some(cur)
}
