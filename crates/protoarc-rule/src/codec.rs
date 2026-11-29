#[cfg(feature = "alloc")]
use alloc::{collections::BTreeMap, string::String, vec::Vec};

use crate::chunk::{ChunkTreeConfig, hash_chunk_tree};
use crate::collection::{
    COLLECTION_ARITY, CollectionParams, LeafKind, TAG_LIST_CHUNK, TAG_LIST_NODE, TAG_LIST_ROOT,
};
#[cfg(feature = "alloc")]
use crate::collection::{
    COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, CollectionLevels, CollectionShape,
};
use crate::error::RuleError;
#[cfg(feature = "alloc")]
use crate::hasher::Sha256Alg;
use crate::hasher::{HasherAlg, HasherSink, RuleHasher, Sha256Hasher, encode_varint_stack};
#[cfg(feature = "alloc")]
use crate::types::BlockKind;
use crate::types::{
    AlgorithmId, FieldKindTag, MapKeyRef, MapKeyTag, NodeKind, Scalar, TreeHash, WireType,
};
#[cfg(feature = "alloc")]
use crate::types::{MapKey, UnknownField};
use crate::varint::{is_valid_wire_varint, write_varint_u32, write_varint_u64};
#[cfg(feature = "alloc")]
use crate::varint::{read_varint_u32, read_varint_usize};
#[cfg(feature = "alloc")]
use crate::view::VecSink;
use crate::view::{
    ByteSink, FieldVisitor, MapEntryVisitor, MapView, NodeView, RepeatedView, UnknownVisitor,
    ValueVisitor,
};

/// Default maximum nesting depth for block decoding.
pub const DEFAULT_MAX_DECODE_DEPTH: usize = 64;

type BytesHashFn<'a, D> = &'a dyn Fn(&[u8], &ChunkTreeConfig) -> Result<D, RuleError>;
type StringHashFn<'a, D> = &'a dyn Fn(&str, &ChunkTreeConfig) -> Result<D, RuleError>;
type ChildHashFn<'a, D> =
    &'a dyn Fn(&dyn NodeViewBridge<D>, &ChunkTreeConfig) -> Result<D, RuleError>;
/// One list collection build, run with a lent chunk-leaf hasher.
type LeafBuild<'f, D> = dyn FnMut(&mut dyn LeafSink<D>) -> Result<D, RuleError> + 'f;
type LeafSinkFn<'a, D> = &'a dyn Fn(&mut LeafBuild<'_, D>) -> Result<D, RuleError>;
type ListNodeFn<'a, D> = &'a dyn Fn(&[D]) -> D;
type ListRootFn<'a, D> = &'a dyn Fn(LeafKind, usize, D) -> Result<D, RuleError>;

struct BodyCallbacks<'a, D> {
    expected_alg: AlgorithmId,
    hash_bytes_tree: BytesHashFn<'a, D>,
    hash_string_tree: StringHashFn<'a, D>,
    hash_child_node: ChildHashFn<'a, D>,
    params: CollectionParams,
    /// Lends a fresh chunk-leaf hasher for the length of one list collection build.
    with_leaf_sink: LeafSinkFn<'a, D>,
    list_node: ListNodeFn<'a, D>,
    list_root: ListRootFn<'a, D>,
}

/// A streaming hasher for list collection chunk leaves: `begin` starts a leaf (writing
/// [`TAG_LIST_CHUNK`]), the leaf body is written through [`ByteSink`], `finish` ends it.
pub(crate) trait LeafSink<D>: ByteSink {
    fn begin(&mut self) -> Result<(), RuleError>;
    fn finish(&mut self) -> D;
}

struct HLeafSink<H: RuleHasher>(H);

impl<H: RuleHasher> ByteSink for HLeafSink<H> {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), RuleError> {
        self.0.update(bytes);
        Ok(())
    }
}

impl<H: RuleHasher> LeafSink<H::Digest> for HLeafSink<H> {
    fn begin(&mut self) -> Result<(), RuleError> {
        self.0 = H::new();
        self.0.update(TAG_LIST_CHUNK);
        Ok(())
    }

    fn finish(&mut self) -> H::Digest {
        core::mem::replace(&mut self.0, H::new()).finalize()
    }
}

fn generic_with_leaf_sink<H: RuleHasher>(
    f: &mut LeafBuild<'_, H::Digest>,
) -> Result<H::Digest, RuleError> {
    let mut sink = HLeafSink::<H>(H::new());
    f(&mut sink)
}

fn generic_list_node<H: RuleHasher>(children: &[H::Digest]) -> H::Digest {
    let mut hdr = [0u8; 10];
    let n = encode_varint_stack(children.len() as u64, &mut hdr);
    let mut h = H::new();
    h.update(TAG_LIST_NODE);
    h.update(&hdr[..n]);
    for c in children {
        h.update(c.as_ref());
    }
    h.finalize()
}

fn generic_list_root<H: RuleHasher>(
    kind: LeafKind,
    len: usize,
    inner: H::Digest,
) -> Result<H::Digest, RuleError> {
    validate_digest(inner, H::ALGORITHM_ID)?;
    let mut len_buf = [0u8; 10];
    let n = encode_varint_stack(len as u64, &mut len_buf);
    let mut h = H::new();
    h.update(TAG_LIST_ROOT);
    h.update(&[kind as u8]);
    h.update(&len_buf[..n]);
    h.update(inner.as_ref());
    Ok(h.finalize())
}

fn with_generic_callbacks<H: RuleHasher, R>(
    params: CollectionParams,
    f: impl FnOnce(&BodyCallbacks<'_, H::Digest>) -> R,
) -> R {
    let cbs = BodyCallbacks {
        expected_alg: H::ALGORITHM_ID,
        hash_bytes_tree: &|bytes, c| hash_chunk_tree::<H>(bytes, c, false),
        hash_string_tree: &|s, c| hash_chunk_tree::<H>(s.as_bytes(), c, true),
        hash_child_node: &|child, c| hash_child_generic::<H>(child, c, params),
        params,
        with_leaf_sink: &generic_with_leaf_sink::<H>,
        list_node: &generic_list_node::<H>,
        list_root: &generic_list_root::<H>,
    };
    f(&cbs)
}

#[cfg(feature = "alloc")]
struct AlgLeafSink<'a> {
    alg: &'a dyn HasherAlg,
    buf: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl ByteSink for AlgLeafSink<'_> {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), RuleError> {
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl LeafSink<TreeHash> for AlgLeafSink<'_> {
    fn begin(&mut self) -> Result<(), RuleError> {
        self.buf.clear();
        Ok(())
    }

    fn finish(&mut self) -> TreeHash {
        self.alg.hash_list_chunk(&self.buf)
    }
}

#[cfg(feature = "alloc")]
fn with_alg_callbacks<R>(
    alg: &dyn HasherAlg,
    params: CollectionParams,
    f: impl FnOnce(&BodyCallbacks<'_, TreeHash>) -> R,
) -> R {
    let cbs = BodyCallbacks {
        expected_alg: alg.algorithm_id(),
        hash_bytes_tree: &|bytes, c| crate::chunk::hash_bytes_chunk_tree_dyn(alg, bytes, c),
        hash_string_tree: &|s, c| crate::chunk::hash_string_chunk_tree_dyn(alg, s, c),
        hash_child_node: &|child, c| hash_child_alg(alg, c, child, params),
        params,
        with_leaf_sink: &|f| {
            let mut sink = AlgLeafSink {
                alg,
                buf: Vec::new(),
            };
            f(&mut sink)
        },
        list_node: &|children| alg.hash_list_node(children),
        list_root: &|kind, len, inner| alg.hash_list_root(kind, len, inner),
    };
    f(&cbs)
}

/// Compute the structural digest of `node` under any [`RuleHasher`].
pub fn hash_node<H: RuleHasher>(
    node: &impl NodeView<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> Result<H::Digest, RuleError> {
    cfg.validate()?;
    let mut sink = HasherSink::<H>::new();
    sink.write(node.kind().domain_tag())?;
    with_generic_callbacks::<H, _>(CollectionParams::V3, |cbs| {
        write_node_body_generic::<H::Digest, _, _>(node, cfg, &mut sink, cbs)
    })?;
    Ok(sink.finalize())
}

fn hash_child_generic<H: RuleHasher>(
    child: &dyn NodeViewBridge<H::Digest>,
    cfg: &ChunkTreeConfig,
    params: CollectionParams,
) -> Result<H::Digest, RuleError> {
    let mut sink = HasherSink::<H>::new();
    sink.write(child.kind().domain_tag())?;
    with_generic_callbacks::<H, _>(params, |cbs| {
        write_node_body_dyn(child, cfg, &mut sink, cbs)
    })?;
    Ok(sink.finalize())
}

/// Compute the structural [`TreeHash`] of `node` under any dynamic [`HasherAlg`].
#[cfg(feature = "alloc")]
pub fn hash_node_dyn(
    alg: &dyn HasherAlg,
    cfg: &ChunkTreeConfig,
    node: &impl NodeView<TreeHash>,
) -> Result<TreeHash, RuleError> {
    hash_node_dyn_with_params(alg, cfg, node, CollectionParams::V3)
}

/// [`hash_node_dyn`] with another list threshold and chunk size. The digests it gives are
/// not format v3 unless `params` is [`CollectionParams::V3`]; it exists for the threshold
/// measurement (core/E5.0.2, `E5.A3` (f)).
#[doc(hidden)]
#[cfg(feature = "alloc")]
pub fn hash_node_dyn_with_params(
    alg: &dyn HasherAlg,
    cfg: &ChunkTreeConfig,
    node: &impl NodeView<TreeHash>,
    params: CollectionParams,
) -> Result<TreeHash, RuleError> {
    cfg.validate()?;
    let mut sink = VecSink(Vec::new());
    with_alg_callbacks(alg, params, |cbs| {
        write_node_body_generic(node, cfg, &mut sink, cbs)
    })?;
    Ok(alg.hash_body(node.kind(), &sink.0))
}

#[cfg(feature = "alloc")]
fn hash_child_alg(
    alg: &dyn HasherAlg,
    cfg: &ChunkTreeConfig,
    child: &dyn NodeViewBridge<TreeHash>,
    params: CollectionParams,
) -> Result<TreeHash, RuleError> {
    let mut sink = VecSink(Vec::new());
    with_alg_callbacks(alg, params, |cbs| {
        write_node_body_dyn(child, cfg, &mut sink, cbs)
    })?;
    Ok(alg.hash_body(child.kind(), &sink.0))
}

/// Encode the compact unified `body` (`c:varint field{c} u:varint unknown{u}`) of `node` into
/// any [`ByteSink`] using the same `BodyEncoder` used by [`hash_node`] and [`encode_node_block`].
pub fn write_node_body<H: RuleHasher>(
    node: &impl NodeView<H::Digest>,
    cfg: &ChunkTreeConfig,
    sink: &mut impl ByteSink,
) -> Result<(), RuleError> {
    cfg.validate()?;
    with_generic_callbacks::<H, _>(CollectionParams::V3, |cbs| {
        write_node_body_generic::<H::Digest, _, _>(node, cfg, sink, cbs)
    })
}

/// Encode `node` into stored-block bytes (`b"PA3M" || body` or `b"PA3B" || body`) under SHA-256.
#[cfg(feature = "alloc")]
pub fn encode_node_block(
    node: &impl NodeView<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Result<Vec<u8>, RuleError> {
    let sha = Sha256Alg::new();
    encode_node_block_with(&sha, node, cfg)
}

/// Encode `node` into stored-block bytes (`b"PA3M" || body` or `b"PA3B" || body`) under `alg`.
#[cfg(feature = "alloc")]
pub fn encode_node_block_with(
    alg: &dyn HasherAlg,
    node: &impl NodeView<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Result<Vec<u8>, RuleError> {
    cfg.validate()?;
    let mut sink = VecSink(Vec::new());
    sink.write(node.kind().block_magic())?;
    with_alg_callbacks(alg, CollectionParams::V3, |cbs| {
        write_node_body_generic(node, cfg, &mut sink, cbs)
    })?;
    Ok(sink.0)
}

/// Every digest of the list collection that `items` (more than [`COLLECTION_THRESHOLD`]
/// elements) is committed as, under `alg`: the leaves, every node level and the root.
#[cfg(feature = "alloc")]
pub fn collection_levels_dyn(
    alg: &dyn HasherAlg,
    cfg: &ChunkTreeConfig,
    items: &impl RepeatedView<TreeHash>,
) -> Result<CollectionLevels, RuleError> {
    cfg.validate()?;
    let len = items.len();
    with_alg_callbacks(alg, CollectionParams::V3, |cbs| {
        let mut sink = AlgLeafSink {
            alg,
            buf: Vec::new(),
        };
        let mut builder = ListBuilder::new(&mut sink, cfg, cbs, len);
        builder.leaves = Some(Vec::new());
        items.visit_items(&mut builder)?;
        let (kind, leaves) = builder.into_leaves()?;
        CollectionLevels::from_leaves(alg, CollectionShape::v3(kind, len)?, leaves)
    })
}

/// The digest and stored block (`PA3S || varint(n) || value{n}`) of one list collection
/// chunk leaf holding `chunk`'s elements, at most [`COLLECTION_CHUNK_SIZE`] non-message
/// values.
#[cfg(feature = "alloc")]
pub fn encode_list_chunk_dyn(
    alg: &dyn HasherAlg,
    cfg: &ChunkTreeConfig,
    chunk: &impl RepeatedView<TreeHash>,
) -> Result<(TreeHash, Vec<u8>), RuleError> {
    cfg.validate()?;
    let n = chunk.len();
    if n == 0 || n > COLLECTION_CHUNK_SIZE {
        return Err(RuleError::InvalidCollectionShape);
    }
    with_alg_callbacks(alg, CollectionParams::V3, |cbs| {
        let mut sink = AlgLeafSink {
            alg,
            buf: Vec::new(),
        };
        let mut builder = ListBuilder::new(&mut sink, cfg, cbs, n);
        builder.single_chunk = true;
        chunk.visit_items(&mut builder)?;
        let digest = builder.finish_single_chunk()?;
        let mut block = Vec::with_capacity(4 + sink.buf.len());
        block.extend_from_slice(BlockKind::CollectionChunk.magic());
        block.extend_from_slice(&sink.buf);
        Ok((digest, block))
    })
}

/// The stored block of a list collection root: `PA3C || leaf_kind || varint(len) || inner`.
#[cfg(feature = "alloc")]
pub fn encode_list_root_block(kind: LeafKind, len: usize, inner_root: &TreeHash) -> Vec<u8> {
    let mut sink = VecSink(Vec::with_capacity(4 + 1 + 10 + 32));
    sink.0.extend_from_slice(BlockKind::CollectionRoot.magic());
    sink.0.push(kind as u8);
    let _ = write_varint_u64(len as u64, &mut sink);
    sink.0.extend_from_slice(inner_root.as_bytes());
    sink.0
}

/// The stored block of a list collection node: `PA3N || varint(k) || child[32]{k}`.
#[cfg(feature = "alloc")]
pub fn encode_list_node_block(children: &[TreeHash]) -> Vec<u8> {
    let mut sink = VecSink(Vec::with_capacity(4 + 1 + 32 * children.len()));
    sink.0.extend_from_slice(BlockKind::CollectionNode.magic());
    let _ = write_varint_u64(children.len() as u64, &mut sink);
    for c in children {
        sink.0.extend_from_slice(c.as_bytes());
    }
    sink.0
}

/// Parse the body (after the magic) of a list collection root block: the leaf kind, the
/// length (above [`COLLECTION_THRESHOLD`]) and the inner root bytes.
#[cfg(feature = "alloc")]
pub fn decode_list_root_body(mut body: &[u8]) -> Result<(LeafKind, usize, [u8; 32]), RuleError> {
    let kind = LeafKind::from_u8(read_u8(&mut body)?)?;
    let len = read_varint_usize(&mut body)?;
    if len <= COLLECTION_THRESHOLD {
        return Err(RuleError::InvalidCollectionShape);
    }
    let inner = read_arr32(&mut body)?;
    if !body.is_empty() {
        return Err(RuleError::TrailingBytes);
    }
    Ok((kind, len, inner))
}

/// Parse the body of a list collection node block: one to four child digests.
#[cfg(feature = "alloc")]
pub fn decode_list_node_body(mut body: &[u8]) -> Result<Vec<[u8; 32]>, RuleError> {
    let k = read_varint_usize(&mut body)?;
    if k == 0 || k > COLLECTION_ARITY || body.len() != k * 32 {
        return Err(RuleError::InvalidCollectionShape);
    }
    Ok(body.as_chunks::<32>().0.to_vec())
}

/// Parse the body of a list collection chunk leaf: one to [`COLLECTION_CHUNK_SIZE`]
/// non-message values.
#[cfg(feature = "alloc")]
pub fn decode_list_chunk_body(
    mut body: &[u8],
    max_depth: Option<usize>,
) -> Result<Vec<DecodedValue>, RuleError> {
    let n = read_varint_usize(&mut body)?;
    if n == 0 || n > COLLECTION_CHUNK_SIZE {
        return Err(RuleError::InvalidCollectionShape);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let v = decode_value(&mut body, 1, max_depth, true, Some(COLLECTION_THRESHOLD))?;
        if matches!(v, DecodedValue::Message(_)) {
            return Err(RuleError::MixedCollection);
        }
        out.push(v);
    }
    if !body.is_empty() {
        return Err(RuleError::TrailingBytes);
    }
    Ok(out)
}

/// Verify a stored block's digest directly (`alg.hash_body(kind, &block[4..]) == expected`)
/// with zero decoding or heap allocation.
pub fn verify_stored_block(
    expected: TreeHash,
    block: &[u8],
    alg: &dyn HasherAlg,
) -> Result<NodeKind, RuleError> {
    if block.len() < 4 {
        return Err(RuleError::UnexpectedEof);
    }
    let kind = NodeKind::from_node_block_magic(&block[..4])?;
    let actual = alg.hash_body(kind, &block[4..]);
    if actual != expected {
        return Err(RuleError::BlockDigestMismatch);
    }
    Ok(kind)
}

/// Verify a SHA-256 stored block directly (`SHA256(tag || &block[4..]) == expected`) without `alloc`.
pub fn verify_stored_block_sha256(expected: [u8; 32], block: &[u8]) -> Result<NodeKind, RuleError> {
    if block.len() < 4 {
        return Err(RuleError::UnexpectedEof);
    }
    let kind = NodeKind::from_node_block_magic(&block[..4])?;
    let mut h = <Sha256Hasher as RuleHasher>::new();
    h.update(kind.domain_tag());
    h.update(&block[4..]);
    if h.finalize() != expected {
        return Err(RuleError::BlockDigestMismatch);
    }
    Ok(kind)
}

// ── Internal object-safe bridge for recursive NodeView<D> ──────────────────

fn write_node_body_generic<D, S, N>(
    node: &N,
    cfg: &ChunkTreeConfig,
    sink: &mut S,
    cbs: &BodyCallbacks<'_, D>,
) -> Result<(), RuleError>
where
    D: DigestBytes,
    S: ByteSink,
    N: NodeView<D>,
{
    write_node_body_bridge(node, cfg, sink, cbs)
}

pub(crate) trait DigestBytes: Copy {
    fn as_digest_bytes(&self) -> &[u8];
    fn algorithm_id(&self) -> Option<AlgorithmId>;
}

impl<T: AsRef<[u8]> + Copy + 'static> DigestBytes for T {
    #[inline]
    fn as_digest_bytes(&self) -> &[u8] {
        self.as_ref()
    }

    #[inline]
    fn algorithm_id(&self) -> Option<AlgorithmId> {
        (self as &dyn core::any::Any)
            .downcast_ref::<TreeHash>()
            .map(TreeHash::algorithm_id)
    }
}

#[inline]
pub(crate) fn validate_digest<D: DigestBytes>(
    digest: D,
    expected_alg: AlgorithmId,
) -> Result<(), RuleError> {
    if let Some(got) = digest.algorithm_id()
        && got != expected_alg
    {
        return Err(RuleError::InvalidAlgorithmId(got.as_u8()));
    }
    let bytes = digest.as_digest_bytes();
    if bytes.len() != 32 {
        return Err(RuleError::InvalidDigestLength {
            expected: 32,
            got: bytes.len(),
        });
    }
    Ok(())
}

impl AsRef<[u8]> for TreeHash {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Object-safe bridge over `NodeView<D>` so `BodyEncoder` can recurse into child nodes
/// without monomorphization explosion.
pub(crate) trait NodeViewBridge<D> {
    fn kind(&self) -> NodeKind;
    fn field_count(&self) -> usize;
    fn visit_fields_erased(
        &self,
        visitor: &mut BodyFieldEncoder<'_, '_, D>,
    ) -> Result<(), RuleError>;
    fn unknown_count(&self) -> usize;
    fn visit_unknown_erased(&self, visitor: &mut BodyUnknownEncoder<'_>) -> Result<(), RuleError>;
}

impl<D: DigestBytes, N: NodeView<D>> NodeViewBridge<D> for N {
    fn kind(&self) -> NodeKind {
        NodeView::kind(self)
    }

    fn field_count(&self) -> usize {
        NodeView::field_count(self)
    }

    fn visit_fields_erased(
        &self,
        visitor: &mut BodyFieldEncoder<'_, '_, D>,
    ) -> Result<(), RuleError> {
        NodeView::visit_fields(self, visitor)
    }

    fn unknown_count(&self) -> usize {
        NodeView::unknown_count(self)
    }

    fn visit_unknown_erased(&self, visitor: &mut BodyUnknownEncoder<'_>) -> Result<(), RuleError> {
        NodeView::visit_unknown(self, visitor)
    }
}

fn write_node_body_dyn<D: DigestBytes>(
    node: &dyn NodeViewBridge<D>,
    cfg: &ChunkTreeConfig,
    sink: &mut dyn ByteSink,
    cbs: &BodyCallbacks<'_, D>,
) -> Result<(), RuleError> {
    write_node_body_bridge(node, cfg, sink, cbs)
}

fn write_node_body_bridge<D: DigestBytes, N: NodeViewBridge<D> + ?Sized>(
    node: &N,
    cfg: &ChunkTreeConfig,
    sink: &mut dyn ByteSink,
    cbs: &BodyCallbacks<'_, D>,
) -> Result<(), RuleError> {
    let expected_fields = node.field_count();
    write_varint_u64(expected_fields as u64, &mut SinkRef(sink))?;

    let mut fv = BodyFieldEncoder {
        sink,
        cfg,
        cbs,
        prev_field: None,
        seen_fields: 0,
    };
    node.visit_fields_erased(&mut fv)?;
    if fv.seen_fields != expected_fields {
        return Err(RuleError::CountMismatch);
    }

    let expected_unknown = node.unknown_count();
    write_varint_u64(expected_unknown as u64, &mut SinkRef(sink))?;
    let mut uv = BodyUnknownEncoder {
        sink,
        seen_unknown: 0,
    };
    node.visit_unknown_erased(&mut uv)?;
    if uv.seen_unknown != expected_unknown {
        return Err(RuleError::CountMismatch);
    }
    Ok(())
}

struct SinkRef<'a>(&'a mut dyn ByteSink);

impl ByteSink for SinkRef<'_> {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), RuleError> {
        self.0.write(bytes)
    }
}

pub(crate) struct BodyFieldEncoder<'a, 'b, D> {
    sink: &'a mut dyn ByteSink,
    cfg: &'b ChunkTreeConfig,
    cbs: &'b BodyCallbacks<'b, D>,
    prev_field: Option<u32>,
    seen_fields: usize,
}

impl<D: DigestBytes> BodyFieldEncoder<'_, '_, D> {
    fn check_field_number(&mut self, field_number: u32) -> Result<(), RuleError> {
        if field_number == 0 {
            return Err(RuleError::InvalidFieldNumber(0));
        }
        if let Some(prev) = self.prev_field
            && field_number <= prev
        {
            return Err(RuleError::NonAscendingFieldNumber {
                prev,
                got: field_number,
            });
        }
        self.prev_field = Some(field_number);
        self.seen_fields += 1;
        write_varint_u32(field_number, &mut SinkRef(self.sink))
    }
}

impl<D: DigestBytes> FieldVisitor<D> for BodyFieldEncoder<'_, '_, D> {
    type Error = RuleError;

    fn visit_scalar(&mut self, field_number: u32, scalar: Scalar) -> Result<(), RuleError> {
        self.check_field_number(field_number)?;
        encode_scalar_payload(scalar, self.sink)
    }

    fn visit_bytes(&mut self, field_number: u32, bytes: &[u8]) -> Result<(), RuleError> {
        self.check_field_number(field_number)?;
        encode_bytes_payload(bytes, self.cfg, self.cbs.hash_bytes_tree, self.sink)
    }

    fn visit_bytes_digest(&mut self, field_number: u32, digest: D) -> Result<(), RuleError> {
        self.check_field_number(field_number)?;
        validate_digest(digest, self.cbs.expected_alg)?;
        self.sink.write(&[FieldKindTag::BytesTree as u8])?;
        self.sink.write(digest.as_digest_bytes())
    }

    fn visit_string(&mut self, field_number: u32, s: &str) -> Result<(), RuleError> {
        self.check_field_number(field_number)?;
        encode_string_payload(s, self.cfg, self.cbs.hash_string_tree, self.sink)
    }

    fn visit_string_digest(&mut self, field_number: u32, digest: D) -> Result<(), RuleError> {
        self.check_field_number(field_number)?;
        validate_digest(digest, self.cbs.expected_alg)?;
        self.sink.write(&[FieldKindTag::StringTree as u8])?;
        self.sink.write(digest.as_digest_bytes())
    }

    fn visit_message_digest(&mut self, field_number: u32, digest: D) -> Result<(), RuleError> {
        self.check_field_number(field_number)?;
        validate_digest(digest, self.cbs.expected_alg)?;
        self.sink.write(&[FieldKindTag::Message as u8])?;
        self.sink.write(digest.as_digest_bytes())
    }

    fn visit_message_node<N: NodeView<D>>(
        &mut self,
        field_number: u32,
        child: &N,
    ) -> Result<(), RuleError> {
        self.check_field_number(field_number)?;
        let digest = (self.cbs.hash_child_node)(child, self.cfg)?;
        validate_digest(digest, self.cbs.expected_alg)?;
        self.sink.write(&[FieldKindTag::Message as u8])?;
        self.sink.write(digest.as_digest_bytes())
    }

    fn visit_repeated<R: RepeatedView<D>>(
        &mut self,
        field_number: u32,
        items: &R,
    ) -> Result<(), RuleError> {
        self.check_field_number(field_number)?;
        let expected = items.len();
        if expected > self.cbs.params.threshold {
            let digest = match items.collection_digest() {
                Some(d) => {
                    validate_digest(d, self.cbs.expected_alg)?;
                    d
                }
                None => build_list_root(items, self.cfg, self.cbs)?,
            };
            self.sink.write(&[FieldKindTag::Collection as u8])?;
            write_varint_u64(expected as u64, &mut SinkRef(self.sink))?;
            return self.sink.write(digest.as_digest_bytes());
        }
        self.sink.write(&[FieldKindTag::Repeated as u8])?;
        write_varint_u64(expected as u64, &mut SinkRef(self.sink))?;
        let mut rv = BodyValueEncoder {
            sink: self.sink,
            cfg: self.cfg,
            cbs: self.cbs,
            seen: 0,
            prev_key_rank: None,
            prev_key_encoded: None,
        };
        items.visit_items(&mut rv)?;
        if rv.seen != expected {
            return Err(RuleError::CountMismatch);
        }
        Ok(())
    }

    fn visit_map<M: MapView<D>>(
        &mut self,
        field_number: u32,
        entries: &M,
    ) -> Result<(), RuleError> {
        self.check_field_number(field_number)?;
        let expected = entries.len();
        self.sink.write(&[FieldKindTag::Map as u8])?;
        write_varint_u64(expected as u64, &mut SinkRef(self.sink))?;
        let mut mv = BodyValueEncoder {
            sink: self.sink,
            cfg: self.cfg,
            cbs: self.cbs,
            seen: 0,
            prev_key_rank: None,
            prev_key_encoded: None,
        };
        entries.visit_entries(&mut mv)?;
        if mv.seen != expected {
            return Err(RuleError::CountMismatch);
        }
        Ok(())
    }
}

struct BodyValueEncoder<'a, 'b, D> {
    sink: &'a mut dyn ByteSink,
    cfg: &'b ChunkTreeConfig,
    cbs: &'b BodyCallbacks<'b, D>,
    seen: usize,
    prev_key_rank: Option<u8>,
    prev_key_encoded: Option<PrevMapKey>,
}

enum PrevMapKey {
    Bool(bool),
    Int(i64),
    Uint(u64),
    #[cfg(feature = "alloc")]
    String(String),
    #[cfg(not(feature = "alloc"))]
    StringPrefix {
        buf: [u8; 64],
        len: usize,
        truncated: bool,
    },
}

impl<D: DigestBytes> ValueVisitor<D> for BodyValueEncoder<'_, '_, D> {
    type Error = RuleError;

    fn visit_scalar(&mut self, scalar: Scalar) -> Result<(), RuleError> {
        self.seen += 1;
        encode_scalar_payload(scalar, self.sink)
    }

    fn visit_bytes(&mut self, bytes: &[u8]) -> Result<(), RuleError> {
        self.seen += 1;
        encode_bytes_payload(bytes, self.cfg, self.cbs.hash_bytes_tree, self.sink)
    }

    fn visit_bytes_digest(&mut self, digest: D) -> Result<(), RuleError> {
        validate_digest(digest, self.cbs.expected_alg)?;
        self.seen += 1;
        self.sink.write(&[FieldKindTag::BytesTree as u8])?;
        self.sink.write(digest.as_digest_bytes())
    }

    fn visit_string(&mut self, s: &str) -> Result<(), RuleError> {
        self.seen += 1;
        encode_string_payload(s, self.cfg, self.cbs.hash_string_tree, self.sink)
    }

    fn visit_string_digest(&mut self, digest: D) -> Result<(), RuleError> {
        validate_digest(digest, self.cbs.expected_alg)?;
        self.seen += 1;
        self.sink.write(&[FieldKindTag::StringTree as u8])?;
        self.sink.write(digest.as_digest_bytes())
    }

    fn visit_message_digest(&mut self, digest: D) -> Result<(), RuleError> {
        validate_digest(digest, self.cbs.expected_alg)?;
        self.seen += 1;
        self.sink.write(&[FieldKindTag::Message as u8])?;
        self.sink.write(digest.as_digest_bytes())
    }

    fn visit_message_node<N: NodeView<D>>(&mut self, child: &N) -> Result<(), RuleError> {
        self.seen += 1;
        let digest = (self.cbs.hash_child_node)(child, self.cfg)?;
        validate_digest(digest, self.cbs.expected_alg)?;
        self.sink.write(&[FieldKindTag::Message as u8])?;
        self.sink.write(digest.as_digest_bytes())
    }
}

impl<D: DigestBytes> MapEntryVisitor<D> for BodyValueEncoder<'_, '_, D> {
    fn begin_entry(&mut self, key: MapKeyRef<'_>) -> Result<(), RuleError> {
        let rank = key.discriminant_rank();
        if let Some(prev_rank) = self.prev_key_rank
            && prev_rank != rank
        {
            return Err(RuleError::NonUniformMapKeyType);
        }
        self.prev_key_rank = Some(rank);

        if let Some(ref prev) = self.prev_key_encoded {
            let ascending = match (prev, key) {
                (PrevMapKey::Bool(p), MapKeyRef::Bool(k)) => !*p && k,
                (PrevMapKey::Int(p), MapKeyRef::Int(k)) => k > *p,
                (PrevMapKey::Uint(p), MapKeyRef::Uint(k)) => k > *p,
                #[cfg(feature = "alloc")]
                (PrevMapKey::String(p), MapKeyRef::String(k)) => k > p.as_str(),
                #[cfg(not(feature = "alloc"))]
                (
                    PrevMapKey::StringPrefix {
                        buf,
                        len,
                        truncated,
                    },
                    MapKeyRef::String(k),
                ) => {
                    let kb = k.as_bytes();
                    let prefix_cmp = kb[..kb.len().min(64)].cmp(&buf[..*len]);
                    match prefix_cmp {
                        core::cmp::Ordering::Less => false,
                        core::cmp::Ordering::Greater => true,
                        core::cmp::Ordering::Equal => {
                            if *truncated || *len == 64 {
                                kb.len() > 64
                            } else {
                                false
                            }
                        }
                    }
                }
                _ => return Err(RuleError::NonUniformMapKeyType),
            };
            if !ascending {
                return Err(RuleError::NonAscendingMapKey);
            }
        }

        self.prev_key_encoded = Some(match key {
            MapKeyRef::Bool(v) => PrevMapKey::Bool(v),
            MapKeyRef::Int(v) => PrevMapKey::Int(v),
            MapKeyRef::Uint(v) => PrevMapKey::Uint(v),
            #[cfg(feature = "alloc")]
            MapKeyRef::String(s) => PrevMapKey::String(String::from(s)),
            #[cfg(not(feature = "alloc"))]
            MapKeyRef::String(s) => {
                let b = s.as_bytes();
                let copy_len = b.len().min(64);
                let mut buf = [0u8; 64];
                buf[..copy_len].copy_from_slice(&b[..copy_len]);
                PrevMapKey::StringPrefix {
                    buf,
                    len: copy_len,
                    truncated: b.len() > 64,
                }
            }
        });

        write_map_key(key, self.sink)
    }
}

// ── List collections (format v3) ────────────────────────────────────────────

/// Build the list collection root of `items` (more elements than the threshold).
fn build_list_root<D: DigestBytes, R: RepeatedView<D>>(
    items: &R,
    cfg: &ChunkTreeConfig,
    cbs: &BodyCallbacks<'_, D>,
) -> Result<D, RuleError> {
    let len = items.len();
    (cbs.with_leaf_sink)(&mut |sink: &mut dyn LeafSink<D>| {
        let mut builder = ListBuilder::new(sink, cfg, cbs, len);
        items.visit_items(&mut builder)?;
        builder.finish()
    })
}

const MAX_LIST_LEVELS: usize = 40;

/// Streaming 4-ary reducer over leaf digests, matching the level-by-level grouping (groups
/// of four, the last group of a level holding the rest, a single-digest level ending it)
/// without allocating.
struct ListReducer<D> {
    levels: Option<[[D; COLLECTION_ARITY]; MAX_LIST_LEVELS]>,
    counts: [usize; MAX_LIST_LEVELS],
}

impl<D: Copy> ListReducer<D> {
    fn new() -> Self {
        Self {
            levels: None,
            counts: [0; MAX_LIST_LEVELS],
        }
    }

    fn push(&mut self, leaf: D, node: ListNodeFn<'_, D>) -> Result<(), RuleError> {
        let levels = self
            .levels
            .get_or_insert([[leaf; COLLECTION_ARITY]; MAX_LIST_LEVELS]);
        let mut carry = leaf;
        let mut lvl = 0;
        loop {
            if lvl >= MAX_LIST_LEVELS {
                return Err(RuleError::LengthOverflow);
            }
            let idx = self.counts[lvl];
            levels[lvl][idx] = carry;
            self.counts[lvl] = idx + 1;
            if self.counts[lvl] < COLLECTION_ARITY {
                return Ok(());
            }
            carry = node(&levels[lvl]);
            self.counts[lvl] = 0;
            lvl += 1;
        }
    }

    fn finish(mut self, node: ListNodeFn<'_, D>) -> Result<D, RuleError> {
        let levels = self
            .levels
            .as_mut()
            .ok_or(RuleError::InvalidCollectionShape)?;
        for lvl in 0..MAX_LIST_LEVELS {
            let count = self.counts[lvl];
            if count == 0 {
                continue;
            }
            let higher = self.counts[lvl + 1..].iter().any(|&c| c > 0);
            if count == 1 && !higher {
                return Ok(levels[lvl][0]);
            }
            let mut carry = node(&levels[lvl][..count]);
            self.counts[lvl] = 0;
            let mut cur = lvl + 1;
            while cur < MAX_LIST_LEVELS {
                let idx = self.counts[cur];
                levels[cur][idx] = carry;
                self.counts[cur] = idx + 1;
                if self.counts[cur] < COLLECTION_ARITY {
                    break;
                }
                carry = node(&levels[cur]);
                self.counts[cur] = 0;
                cur += 1;
            }
        }
        Err(RuleError::InvalidCollectionShape)
    }
}

/// Receives a list's elements and turns them into leaves: each message element's digest, or
/// chunks of up to `params.chunk_size` consecutive non-message values hashed through the
/// lent [`LeafSink`].
struct ListBuilder<'s, 'b, D> {
    sink: &'s mut dyn LeafSink<D>,
    cfg: &'b ChunkTreeConfig,
    cbs: &'b BodyCallbacks<'b, D>,
    len: usize,
    kind: Option<LeafKind>,
    seen: usize,
    fill: usize,
    target: usize,
    reducer: ListReducer<D>,
    /// Collect the leaves instead of reducing them (for [`CollectionLevels`]).
    #[cfg(feature = "alloc")]
    leaves: Option<Vec<D>>,
    /// Hash exactly one chunk (all `len` values) and keep its digest.
    #[cfg(feature = "alloc")]
    single_chunk: bool,
    #[cfg(feature = "alloc")]
    last_leaf: Option<D>,
}

impl<'s, 'b, D: DigestBytes> ListBuilder<'s, 'b, D> {
    fn new(
        sink: &'s mut dyn LeafSink<D>,
        cfg: &'b ChunkTreeConfig,
        cbs: &'b BodyCallbacks<'b, D>,
        len: usize,
    ) -> Self {
        Self {
            sink,
            cfg,
            cbs,
            len,
            kind: None,
            seen: 0,
            fill: 0,
            target: 0,
            reducer: ListReducer::new(),
            #[cfg(feature = "alloc")]
            leaves: None,
            #[cfg(feature = "alloc")]
            single_chunk: false,
            #[cfg(feature = "alloc")]
            last_leaf: None,
        }
    }

    fn chunk_size(&self) -> usize {
        #[cfg(feature = "alloc")]
        if self.single_chunk {
            return self.len;
        }
        self.cbs.params.chunk_size
    }

    fn leaf(&mut self, d: D) -> Result<(), RuleError> {
        #[cfg(feature = "alloc")]
        {
            if self.single_chunk {
                self.last_leaf = Some(d);
                return Ok(());
            }
            if let Some(leaves) = &mut self.leaves {
                leaves.push(d);
                return Ok(());
            }
        }
        self.reducer.push(d, self.cbs.list_node)
    }

    /// Start a value: check the leaf kind and count, and open a chunk if none is open.
    fn begin_value(&mut self) -> Result<(), RuleError> {
        match self.kind {
            None => self.kind = Some(LeafKind::Values),
            Some(LeafKind::Message) => return Err(RuleError::MixedCollection),
            Some(LeafKind::Values) => {}
        }
        if self.seen >= self.len {
            return Err(RuleError::CountMismatch);
        }
        if self.fill == 0 {
            self.target = (self.len - self.seen).min(self.chunk_size());
            self.sink.begin()?;
            let sink: &mut dyn ByteSink = &mut *self.sink;
            write_varint_u64(self.target as u64, &mut SinkRef(sink))?;
        }
        Ok(())
    }

    /// End a value, closing the chunk when it is full.
    fn end_value(&mut self) -> Result<(), RuleError> {
        self.fill += 1;
        self.seen += 1;
        if self.fill == self.target {
            self.fill = 0;
            let d = self.sink.finish();
            self.leaf(d)?;
        }
        Ok(())
    }

    fn message(&mut self, d: D) -> Result<(), RuleError> {
        validate_digest(d, self.cbs.expected_alg)?;
        match self.kind {
            None => self.kind = Some(LeafKind::Message),
            Some(LeafKind::Values) => return Err(RuleError::MixedCollection),
            Some(LeafKind::Message) => {}
        }
        #[cfg(feature = "alloc")]
        if self.single_chunk {
            return Err(RuleError::MixedCollection);
        }
        if self.seen >= self.len {
            return Err(RuleError::CountMismatch);
        }
        self.seen += 1;
        self.leaf(d)
    }

    fn finish(self) -> Result<D, RuleError> {
        if self.seen != self.len {
            return Err(RuleError::CountMismatch);
        }
        let kind = self.kind.ok_or(RuleError::InvalidCollectionShape)?;
        let inner = self.reducer.finish(self.cbs.list_node)?;
        (self.cbs.list_root)(kind, self.len, inner)
    }

    #[cfg(feature = "alloc")]
    fn into_leaves(self) -> Result<(LeafKind, Vec<D>), RuleError> {
        if self.seen != self.len {
            return Err(RuleError::CountMismatch);
        }
        let kind = self.kind.ok_or(RuleError::InvalidCollectionShape)?;
        Ok((kind, self.leaves.unwrap_or_default()))
    }

    #[cfg(feature = "alloc")]
    fn finish_single_chunk(self) -> Result<D, RuleError> {
        if self.seen != self.len {
            return Err(RuleError::CountMismatch);
        }
        self.last_leaf.ok_or(RuleError::InvalidCollectionShape)
    }
}

impl<D: DigestBytes> ValueVisitor<D> for ListBuilder<'_, '_, D> {
    type Error = RuleError;

    fn visit_scalar(&mut self, scalar: Scalar) -> Result<(), RuleError> {
        self.begin_value()?;
        encode_scalar_payload(scalar, &mut *self.sink)?;
        self.end_value()
    }

    fn visit_bytes(&mut self, bytes: &[u8]) -> Result<(), RuleError> {
        self.begin_value()?;
        encode_bytes_payload(bytes, self.cfg, self.cbs.hash_bytes_tree, &mut *self.sink)?;
        self.end_value()
    }

    fn visit_bytes_digest(&mut self, digest: D) -> Result<(), RuleError> {
        validate_digest(digest, self.cbs.expected_alg)?;
        self.begin_value()?;
        self.sink.write(&[FieldKindTag::BytesTree as u8])?;
        self.sink.write(digest.as_digest_bytes())?;
        self.end_value()
    }

    fn visit_string(&mut self, s: &str) -> Result<(), RuleError> {
        self.begin_value()?;
        encode_string_payload(s, self.cfg, self.cbs.hash_string_tree, &mut *self.sink)?;
        self.end_value()
    }

    fn visit_string_digest(&mut self, digest: D) -> Result<(), RuleError> {
        validate_digest(digest, self.cbs.expected_alg)?;
        self.begin_value()?;
        self.sink.write(&[FieldKindTag::StringTree as u8])?;
        self.sink.write(digest.as_digest_bytes())?;
        self.end_value()
    }

    fn visit_message_digest(&mut self, digest: D) -> Result<(), RuleError> {
        self.message(digest)
    }

    fn visit_message_node<N: NodeView<D>>(&mut self, child: &N) -> Result<(), RuleError> {
        let digest = (self.cbs.hash_child_node)(child, self.cfg)?;
        self.message(digest)
    }
}

/// Hash one list collection chunk leaf over `chunk` (at most [`COLLECTION_CHUNK_SIZE`]
/// non-message values) under `H`, for proof verification.
#[cfg(feature = "alloc")]
pub(crate) fn hash_list_chunk_generic<H: RuleHasher, R: RepeatedView<H::Digest>>(
    chunk: &R,
    cfg: &ChunkTreeConfig,
) -> Result<H::Digest, RuleError> {
    let n = chunk.len();
    if n == 0 || n > COLLECTION_CHUNK_SIZE {
        return Err(RuleError::InvalidCollectionShape);
    }
    with_generic_callbacks::<H, _>(CollectionParams::V3, |cbs| {
        let mut sink = HLeafSink::<H>(H::new());
        let mut builder = ListBuilder::new(&mut sink, cfg, cbs, n);
        builder.single_chunk = true;
        chunk.visit_items(&mut builder)?;
        builder.finish_single_chunk()
    })
}

/// Hash a list collection node under `H`, for proof verification.
#[cfg(feature = "alloc")]
pub(crate) fn hash_list_node_generic<H: RuleHasher>(children: &[H::Digest]) -> H::Digest {
    generic_list_node::<H>(children)
}

/// Hash a list collection root under `H`, for proof verification.
#[cfg(feature = "alloc")]
pub(crate) fn hash_list_root_generic<H: RuleHasher>(
    kind: LeafKind,
    len: usize,
    inner: H::Digest,
) -> Result<H::Digest, RuleError> {
    generic_list_root::<H>(kind, len, inner)
}

pub(crate) fn write_map_key(key: MapKeyRef<'_>, sink: &mut dyn ByteSink) -> Result<(), RuleError> {
    match key {
        MapKeyRef::Bool(v) => sink.write(&[MapKeyTag::Bool as u8, u8::from(v)]),
        MapKeyRef::Int(v) => {
            sink.write(&[MapKeyTag::Int as u8])?;
            sink.write(&v.to_le_bytes())
        }
        MapKeyRef::Uint(v) => {
            sink.write(&[MapKeyTag::Uint as u8])?;
            sink.write(&v.to_le_bytes())
        }
        MapKeyRef::String(s) => {
            sink.write(&[MapKeyTag::String as u8])?;
            let b = s.as_bytes();
            write_varint_u64(b.len() as u64, &mut SinkRef(sink))?;
            sink.write(b)
        }
    }
}

pub(crate) struct BodyUnknownEncoder<'a> {
    sink: &'a mut dyn ByteSink,
    seen_unknown: usize,
}

impl UnknownVisitor for BodyUnknownEncoder<'_> {
    type Error = RuleError;

    fn visit_unknown(
        &mut self,
        field_number: u32,
        wire_type: WireType,
        raw_bytes: &[u8],
    ) -> Result<(), RuleError> {
        if field_number == 0 {
            return Err(RuleError::InvalidFieldNumber(0));
        }
        validate_unknown_payload(wire_type, raw_bytes)?;
        self.seen_unknown += 1;
        write_varint_u32(field_number, &mut SinkRef(self.sink))?;
        self.sink.write(&[wire_type as u8])?;
        write_varint_u64(raw_bytes.len() as u64, &mut SinkRef(self.sink))?;
        self.sink.write(raw_bytes)
    }
}

fn validate_unknown_payload(wire_type: WireType, raw_bytes: &[u8]) -> Result<(), RuleError> {
    let ok = match wire_type {
        WireType::Varint => is_valid_wire_varint(raw_bytes),
        WireType::Fixed64 => raw_bytes.len() == 8,
        WireType::LengthDelimited => true,
        WireType::Fixed32 => raw_bytes.len() == 4,
    };
    if ok {
        Ok(())
    } else {
        Err(RuleError::InvalidUnknownPayload(wire_type as u8))
    }
}

fn encode_scalar_payload(scalar: Scalar, sink: &mut dyn ByteSink) -> Result<(), RuleError> {
    match scalar {
        Scalar::Bool(v) => sink.write(&[FieldKindTag::Bool as u8, u8::from(v)]),
        Scalar::Int32(v) => {
            sink.write(&[FieldKindTag::Int32 as u8])?;
            sink.write(&v.to_le_bytes())
        }
        Scalar::Int64(v) => {
            sink.write(&[FieldKindTag::Int64 as u8])?;
            sink.write(&v.to_le_bytes())
        }
        Scalar::Uint32(v) => {
            sink.write(&[FieldKindTag::Uint32 as u8])?;
            sink.write(&v.to_le_bytes())
        }
        Scalar::Uint64(v) => {
            sink.write(&[FieldKindTag::Uint64 as u8])?;
            sink.write(&v.to_le_bytes())
        }
        Scalar::Float(v) => {
            // Exact IEEE-754 bits: no -0.0 or NaN payload folding.
            sink.write(&[FieldKindTag::Float as u8])?;
            sink.write(&v.to_bits().to_le_bytes())
        }
        Scalar::Double(v) => {
            // Exact IEEE-754 bits: no -0.0 or NaN payload folding.
            sink.write(&[FieldKindTag::Double as u8])?;
            sink.write(&v.to_bits().to_le_bytes())
        }
        Scalar::Enum(v) => {
            sink.write(&[FieldKindTag::Enum as u8])?;
            sink.write(&v.to_le_bytes())
        }
    }
}

fn encode_bytes_payload<D: DigestBytes>(
    bytes: &[u8],
    cfg: &ChunkTreeConfig,
    hash_bytes_tree: BytesHashFn<'_, D>,
    sink: &mut dyn ByteSink,
) -> Result<(), RuleError> {
    if bytes.len() <= cfg.inline_bytes_threshold {
        sink.write(&[FieldKindTag::BytesInline as u8])?;
        write_varint_u64(bytes.len() as u64, &mut SinkRef(sink))?;
        sink.write(bytes)
    } else {
        let digest = hash_bytes_tree(bytes, cfg)?;
        sink.write(&[FieldKindTag::BytesTree as u8])?;
        sink.write(digest.as_digest_bytes())
    }
}

fn encode_string_payload<D: DigestBytes>(
    s: &str,
    cfg: &ChunkTreeConfig,
    hash_string_tree: StringHashFn<'_, D>,
    sink: &mut dyn ByteSink,
) -> Result<(), RuleError> {
    let bytes = s.as_bytes();
    if bytes.len() <= cfg.inline_bytes_threshold {
        sink.write(&[FieldKindTag::StringInline as u8])?;
        write_varint_u64(bytes.len() as u64, &mut SinkRef(sink))?;
        sink.write(bytes)
    } else {
        let digest = hash_string_tree(s, cfg)?;
        sink.write(&[FieldKindTag::StringTree as u8])?;
        sink.write(digest.as_digest_bytes())
    }
}

// ── Decoded node representation & decoder (alloc) ──────────────────────────

#[cfg(feature = "alloc")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum DecodedValue {
    Scalar(Scalar),
    BytesInline(Vec<u8>),
    BytesTree([u8; 32]),
    StringInline(String),
    StringTree([u8; 32]),
    Message([u8; 32]),
    Repeated(Vec<DecodedValue>),
    Map(BTreeMap<MapKey, DecodedValue>),
    /// A list above the inline threshold, by its collection root (format v3).
    Collection {
        len: usize,
        digest: [u8; 32],
    },
}

#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedNode {
    pub kind: NodeKind,
    pub fields: BTreeMap<u32, DecodedValue>,
    pub unknown: Vec<UnknownField>,
}

/// Decode a node block (`PA3M` / `PA3B` || `body`), enforcing canonical varints, strictly
/// ascending field numbers and map keys, valid UTF-8, and depth bounds.
#[cfg(feature = "alloc")]
pub fn decode_node_block(input: &[u8], max_depth: Option<usize>) -> Result<DecodedNode, RuleError> {
    if input.len() < 4 {
        return Err(RuleError::UnexpectedEof);
    }
    let kind = NodeKind::from_node_block_magic(&input[..4])?;
    decode_node_body(kind, &input[4..], max_depth)
}

/// Decode a compact format v3 `body` slice for a known [`NodeKind`]. An inline list (`0x0E`)
/// holds at most [`COLLECTION_THRESHOLD`] elements; a longer one is a collection (`0x10`).
#[cfg(feature = "alloc")]
pub fn decode_node_body(
    kind: NodeKind,
    input: &[u8],
    max_depth: Option<usize>,
) -> Result<DecodedNode, RuleError> {
    decode_node_body_bounded(kind, input, max_depth, Some(COLLECTION_THRESHOLD))
}

/// Decode a node body without format v3's bound on inline lists: an inline list (`0x0E`) of
/// any length is accepted. This is the body grammar of format v2, which had no collections;
/// the v2 → v3 migration in `protoarc-tree` (core/E5.1.2) decodes v2 node bodies with it after
/// verifying them under the v2 tags. It verifies no digest and reads no magic. A format v3
/// reader uses [`decode_node_body`], which refuses an inline list above
/// [`COLLECTION_THRESHOLD`].
#[cfg(feature = "alloc")]
pub fn decode_node_body_lists_unbounded(
    kind: NodeKind,
    input: &[u8],
    max_depth: Option<usize>,
) -> Result<DecodedNode, RuleError> {
    decode_node_body_bounded(kind, input, max_depth, None)
}

/// Decode a node body, refusing an inline list longer than `inline_list_max` when it is set.
#[cfg(feature = "alloc")]
fn decode_node_body_bounded(
    kind: NodeKind,
    mut input: &[u8],
    max_depth: Option<usize>,
    inline_list_max: Option<usize>,
) -> Result<DecodedNode, RuleError> {
    let field_count = read_varint_usize(&mut input)?;
    if field_count > input.len() {
        return Err(RuleError::LengthOverflow);
    }

    let mut fields = BTreeMap::new();
    let mut prev_field: Option<u32> = None;
    for _ in 0..field_count {
        let field_number = read_varint_u32(&mut input)?;
        if field_number == 0 {
            return Err(RuleError::InvalidFieldNumber(0));
        }
        if let Some(prev) = prev_field
            && field_number <= prev
        {
            return Err(RuleError::NonAscendingFieldNumber {
                prev,
                got: field_number,
            });
        }
        prev_field = Some(field_number);
        let val = decode_value(&mut input, 0, max_depth, false, inline_list_max)?;
        fields.insert(field_number, val);
    }

    let unknown_count = read_varint_usize(&mut input)?;
    if unknown_count > input.len() {
        return Err(RuleError::LengthOverflow);
    }
    let mut unknown = Vec::with_capacity(unknown_count.min(1024));
    for _ in 0..unknown_count {
        let field_number = read_varint_u32(&mut input)?;
        if field_number == 0 {
            return Err(RuleError::InvalidFieldNumber(0));
        }
        let wt_raw = read_u8(&mut input)?;
        let wire_type = WireType::from_u8(wt_raw).ok_or(RuleError::InvalidWireType(wt_raw))?;
        let raw_bytes = read_len_bytes(&mut input)?.to_vec();
        validate_unknown_payload(wire_type, &raw_bytes)?;
        unknown.push(UnknownField {
            field_number,
            wire_type,
            raw_bytes,
        });
    }

    if !input.is_empty() {
        return Err(RuleError::TrailingBytes);
    }

    Ok(DecodedNode {
        kind,
        fields,
        unknown,
    })
}

#[cfg(feature = "alloc")]
fn decode_value(
    input: &mut &[u8],
    depth: usize,
    max_depth: Option<usize>,
    in_collection: bool,
    inline_list_max: Option<usize>,
) -> Result<DecodedValue, RuleError> {
    if let Some(limit) = max_depth
        && depth >= limit
    {
        return Err(RuleError::MaxDepthExceeded(limit));
    }

    let tag_raw = read_u8(input)?;
    let tag = FieldKindTag::from_u8(tag_raw)?;
    match tag {
        FieldKindTag::Bool => match read_u8(input)? {
            0 => Ok(DecodedValue::Scalar(Scalar::Bool(false))),
            1 => Ok(DecodedValue::Scalar(Scalar::Bool(true))),
            v => Err(RuleError::InvalidBoolByte(v)),
        },
        FieldKindTag::Int32 => Ok(DecodedValue::Scalar(Scalar::Int32(i32::from_le_bytes(
            read_arr4(input)?,
        )))),
        FieldKindTag::Int64 => Ok(DecodedValue::Scalar(Scalar::Int64(i64::from_le_bytes(
            read_arr8(input)?,
        )))),
        FieldKindTag::Uint32 => Ok(DecodedValue::Scalar(Scalar::Uint32(u32::from_le_bytes(
            read_arr4(input)?,
        )))),
        FieldKindTag::Uint64 => Ok(DecodedValue::Scalar(Scalar::Uint64(u64::from_le_bytes(
            read_arr8(input)?,
        )))),
        FieldKindTag::Float => Ok(DecodedValue::Scalar(Scalar::Float(f32::from_bits(
            u32::from_le_bytes(read_arr4(input)?),
        )))),
        FieldKindTag::Double => Ok(DecodedValue::Scalar(Scalar::Double(f64::from_bits(
            u64::from_le_bytes(read_arr8(input)?),
        )))),
        FieldKindTag::Enum => Ok(DecodedValue::Scalar(Scalar::Enum(i32::from_le_bytes(
            read_arr4(input)?,
        )))),
        FieldKindTag::BytesInline => Ok(DecodedValue::BytesInline(read_len_bytes(input)?.to_vec())),
        FieldKindTag::BytesTree => Ok(DecodedValue::BytesTree(read_arr32(input)?)),
        FieldKindTag::StringInline => {
            let b = read_len_bytes(input)?;
            let s = core::str::from_utf8(b).map_err(|_| RuleError::InvalidUtf8)?;
            Ok(DecodedValue::StringInline(String::from(s)))
        }
        FieldKindTag::StringTree => Ok(DecodedValue::StringTree(read_arr32(input)?)),
        FieldKindTag::Message => Ok(DecodedValue::Message(read_arr32(input)?)),
        FieldKindTag::Repeated => {
            if in_collection {
                return Err(RuleError::NestedCollection);
            }
            let count = read_varint_usize(input)?;
            if inline_list_max.is_some_and(|max| count > max) {
                return Err(RuleError::InvalidCollectionShape);
            }
            if count > input.len() {
                return Err(RuleError::LengthOverflow);
            }
            let mut items = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                items.push(decode_value(
                    input,
                    depth + 1,
                    max_depth,
                    true,
                    inline_list_max,
                )?);
            }
            Ok(DecodedValue::Repeated(items))
        }
        FieldKindTag::Map => {
            if in_collection {
                return Err(RuleError::NestedCollection);
            }
            let count = read_varint_usize(input)?;
            if count > input.len() {
                return Err(RuleError::LengthOverflow);
            }
            let mut entries = BTreeMap::new();
            let mut prev_key: Option<MapKey> = None;
            for _ in 0..count {
                let k = decode_map_key(input)?;
                if let Some(ref prev) = prev_key {
                    if core::mem::discriminant(&k) != core::mem::discriminant(prev) {
                        return Err(RuleError::NonUniformMapKeyType);
                    }
                    if &k <= prev {
                        return Err(RuleError::NonAscendingMapKey);
                    }
                }
                prev_key = Some(k.clone());
                let v = decode_value(input, depth + 1, max_depth, true, inline_list_max)?;
                entries.insert(k, v);
            }
            Ok(DecodedValue::Map(entries))
        }
        FieldKindTag::Collection => {
            if in_collection {
                return Err(RuleError::NestedCollection);
            }
            let len = read_varint_usize(input)?;
            if len <= COLLECTION_THRESHOLD {
                return Err(RuleError::InvalidCollectionShape);
            }
            Ok(DecodedValue::Collection {
                len,
                digest: read_arr32(input)?,
            })
        }
    }
}

#[cfg(feature = "alloc")]
fn decode_map_key(input: &mut &[u8]) -> Result<MapKey, RuleError> {
    let tag_raw = read_u8(input)?;
    let tag = MapKeyTag::from_u8(tag_raw)?;
    match tag {
        MapKeyTag::Bool => match read_u8(input)? {
            0 => Ok(MapKey::Bool(false)),
            1 => Ok(MapKey::Bool(true)),
            v => Err(RuleError::InvalidBoolByte(v)),
        },
        MapKeyTag::Int => Ok(MapKey::Int(i64::from_le_bytes(read_arr8(input)?))),
        MapKeyTag::Uint => Ok(MapKey::Uint(u64::from_le_bytes(read_arr8(input)?))),
        MapKeyTag::String => {
            let b = read_len_bytes(input)?;
            let s = core::str::from_utf8(b).map_err(|_| RuleError::InvalidUtf8)?;
            Ok(MapKey::String(String::from(s)))
        }
    }
}

#[cfg(feature = "alloc")]
fn take_exact<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], RuleError> {
    if input.len() < len {
        return Err(RuleError::UnexpectedEof);
    }
    let (head, rest) = input.split_at(len);
    *input = rest;
    Ok(head)
}

#[cfg(feature = "alloc")]
fn read_u8(input: &mut &[u8]) -> Result<u8, RuleError> {
    Ok(take_exact(input, 1)?[0])
}

#[cfg(feature = "alloc")]
fn read_arr4(input: &mut &[u8]) -> Result<[u8; 4], RuleError> {
    let mut arr = [0u8; 4];
    arr.copy_from_slice(take_exact(input, 4)?);
    Ok(arr)
}

#[cfg(feature = "alloc")]
fn read_arr8(input: &mut &[u8]) -> Result<[u8; 8], RuleError> {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(take_exact(input, 8)?);
    Ok(arr)
}

#[cfg(feature = "alloc")]
fn read_arr32(input: &mut &[u8]) -> Result<[u8; 32], RuleError> {
    let mut arr = [0u8; 32];
    arr.copy_from_slice(take_exact(input, 32)?);
    Ok(arr)
}

#[cfg(feature = "alloc")]
fn read_len_bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], RuleError> {
    let len = read_varint_usize(input)?;
    take_exact(input, len)
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use sha2::Digest as _;

    use super::*;

    /// The list root commits its own length, under both hashers, for both leaf kinds; and
    /// both hashers agree with the SPEC preimage. A proof's tampered length is also caught
    /// by the parent body's `varint(len)`, so this is the check that the root binds it.
    #[test]
    fn the_list_root_commits_its_length_under_both_hashers() {
        let alg = Sha256Alg::new();
        let inner = [0x11u8; 32];
        for kind in [LeafKind::Message, LeafKind::Values] {
            let mut preimage = TAG_LIST_ROOT.to_vec();
            preimage.push(kind as u8);
            preimage.push(17);
            preimage.extend_from_slice(&inner);
            let expected: [u8; 32] = sha2::Sha256::digest(&preimage).into();

            let generic = |len| hash_list_root_generic::<Sha256Hasher>(kind, len, inner).unwrap();
            let dyn_root = |len| {
                alg.hash_list_root(kind, len, TreeHash::sha256(inner))
                    .unwrap()
            };
            assert_eq!(generic(17), expected);
            assert_eq!(dyn_root(17), TreeHash::sha256(expected));
            assert_ne!(generic(17), generic(18));
            assert_ne!(dyn_root(17), dyn_root(18));
        }
    }
}
