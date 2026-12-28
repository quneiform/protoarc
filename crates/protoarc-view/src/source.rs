// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use protoarc_tree::{
    ArcError, Bytes as TreeBytes, ChunkTreeConfig, FieldPath, FieldValue, MapKey, MapScheme,
    MerkleMap, NodeKind, PathStep, ProtoArc, ProtoNode, RedactionMode,
};

use crate::ByteRegion;

/// Why bytes are not a value of the format.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("refused at byte {at}: {why}")]
pub struct Refusal {
    /// Position in the bytes that the decoder was given.
    pub at: u64,
    pub why: String,
}

impl Refusal {
    pub fn new(at: u64, why: impl Into<String>) -> Self {
        Self {
            at,
            why: why.into(),
        }
    }
}

/// Bytes that come from a tree.
pub trait Bytes {
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether there are at least `len` bytes. A decoder should ask this and not [`Self::len`], which
    /// makes its answer depend on where the bytes end.
    fn has(&self, len: u64) -> bool {
        len <= self.len()
    }

    /// Exactly the bytes of `range`, or a refusal.
    fn read(&self, range: Range<u64>) -> Result<Cow<'_, [u8]>, Refusal>;

    /// Where in the tree the bits of `bits` are.
    fn carrier(&self, bits: Range<u64>) -> ByteRegion;

    /// Everything in the tree that decided what they are. It contains [`Self::carrier`].
    fn read_region(&self, bits: Range<u64>) -> ByteRegion {
        self.carrier(bits)
    }
}

fn within(range: &Range<u64>, len: u64) -> Result<Range<usize>, Refusal> {
    if range.start > range.end || range.end > len {
        let why = format!("{range:?} is not in {len} bytes");
        return Err(Refusal::new(range.start.min(len), why));
    }
    let at = |at| usize::try_from(at).map_err(|_| Refusal::new(at, "past this host's memory"));
    Ok(at(range.start)?..at(range.end)?)
}

/// One `bytes` value of a tree.
#[derive(Clone, Debug)]
pub struct InTree<'a> {
    value: FieldPath,
    bytes: &'a [u8],
}

impl<'a> InTree<'a> {
    /// `None` where the tree has no `bytes` value there. One that is not loaded is an error.
    pub fn new(tree: &'a ProtoArc, value: &FieldPath) -> Result<Option<Self>, ArcError> {
        Ok(match tree.get(value)? {
            Some(FieldValue::Bytes(bytes)) => Some(Self {
                value: value.clone(),
                bytes,
            }),
            _ => None,
        })
    }

    /// Build a single-field `ProtoArc` holding `raw` at `field` with default chunking.
    pub fn build_bytes(field: u32, raw: impl Into<TreeBytes>) -> ProtoArc {
        ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(field, FieldValue::Bytes(raw.into()))]),
            Vec::new(),
        )))
    }

    /// Build a single-field `ProtoArc` holding `raw` at `field` with an explicit byte-chunk size
    /// (`inline_bytes_threshold = 0`, `arity = 4`), enabling sub-blob selective-disclosure proofs.
    pub fn build_chunked(
        field: u32,
        chunk_size: usize,
        raw: impl Into<TreeBytes>,
    ) -> Result<ProtoArc, ArcError> {
        let cfg = ChunkTreeConfig::new(0, chunk_size, 4)?;
        let node = ProtoNode::with_chunk_config(
            NodeKind::Message,
            RedactionMode::None,
            BTreeMap::from([(field, FieldValue::Bytes(raw.into()))]),
            Vec::new(),
            cfg,
        )?;
        Ok(ProtoArc::from_node(Arc::new(node)))
    }
}

impl Bytes for InTree<'_> {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read(&self, range: Range<u64>) -> Result<Cow<'_, [u8]>, Refusal> {
        Ok(Cow::Borrowed(&self.bytes[within(&range, self.len())?]))
    }

    fn carrier(&self, bits: Range<u64>) -> ByteRegion {
        ByteRegion::of(&self.value, bits)
    }
}

/// One `bytes` or `string` value of a cold or partially hydrated tree backed by a `BlockStore`.
///
/// Reads only the 1-block `ByteChunkRoot` header on construction and loads only the overlapping
/// 4 KiB `ByteChunkLeaf` blocks on [`Bytes::read`].
pub struct ColdInTree<'a, S: protoarc_tree::BlockStore + ?Sized> {
    tree: &'a ProtoArc,
    store: &'a S,
    alg: &'a dyn protoarc_tree::HasherAlg,
    opts: protoarc_tree::DecodeOptions,
    value: FieldPath,
    len: u64,
}

impl<'a, S: protoarc_tree::BlockStore + ?Sized> ColdInTree<'a, S> {
    /// Construct a cold byte-slice reader over `value` (SHA-256). Returns `Ok(None)` if the
    /// field is absent.
    pub fn new(
        tree: &'a ProtoArc,
        store: &'a S,
        value: &FieldPath,
    ) -> Result<Option<Self>, ArcError> {
        static SHA256: protoarc_tree::Sha256Alg = protoarc_tree::Sha256Alg::new();
        let opts = protoarc_tree::DecodeOptions::untrusted().with_map_scheme(tree.map_scheme());
        Self::new_with(tree, store, &SHA256, opts, value)
    }

    /// Construct a cold byte-slice reader over `value` under explicit `alg` and `opts`.
    pub fn new_with(
        tree: &'a ProtoArc,
        store: &'a S,
        alg: &'a dyn protoarc_tree::HasherAlg,
        opts: protoarc_tree::DecodeOptions,
        value: &FieldPath,
    ) -> Result<Option<Self>, ArcError> {
        let Some(len) = tree.get_bytes_len_hydrating_with(value, alg, store, &opts)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            tree,
            store,
            alg,
            opts,
            value: value.clone(),
            len,
        }))
    }
}

impl<S: protoarc_tree::BlockStore + ?Sized> Bytes for ColdInTree<'_, S> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&self, range: Range<u64>) -> Result<Cow<'_, [u8]>, Refusal> {
        let _ = within(&range, self.len)?;
        if range.start == range.end {
            return Ok(Cow::Borrowed(&[]));
        }
        let mut steps = self.value.steps().to_vec();
        if let Some(last) = steps.last_mut() {
            last.byte_range = Some(protoarc_tree::ByteRange::bounded(range.start, range.end));
        }
        let ranged = FieldPath::new(steps);
        match self
            .tree
            .get_bytes_slice_hydrating_with(&ranged, self.alg, self.store, &self.opts)
        {
            Ok(Some(b)) if b.len() as u64 == range.end - range.start => Ok(Cow::Owned(b.to_vec())),
            Ok(Some(_)) | Ok(None) => Err(Refusal::new(
                range.start,
                "cold byte slice vanished or changed length",
            )),
            Err(err) => Err(Refusal::new(range.start, err.to_string())),
        }
    }

    fn carrier(&self, bits: Range<u64>) -> ByteRegion {
        ByteRegion::of(&self.value, bits)
    }
}

/// Pages of one size in a `map<uint64, bytes>`, by number, seen as one run of bytes. A page that the
/// map does not have is zero.
#[derive(Clone, Debug)]
pub struct Pages<'a> {
    tree: &'a ProtoArc,
    field: u32,
    page_bytes: u64,
    len: u64,
}

impl<'a> Pages<'a> {
    pub fn new(tree: &'a ProtoArc, field: u32, page_bytes: u64, len: u64) -> Self {
        assert!(page_bytes > 0, "pages of no size");
        Self {
            tree,
            field,
            page_bytes,
            len,
        }
    }

    /// Build a `Radix16V1` `ProtoArc` with `num_pages` zero-filled pages of `page_bytes` bytes
    /// each at `field`. All initial pages share one underlying zero buffer via `Bytes::clone`.
    pub fn build_empty(
        field: u32,
        page_bytes: usize,
        num_pages: u64,
    ) -> Result<ProtoArc, ArcError> {
        assert!(page_bytes > 0, "pages of no size");
        let zero = TreeBytes::from(vec![0u8; page_bytes]);
        let entries =
            (0..num_pages).map(|pid| (MapKey::Uint(pid), FieldValue::Bytes(zero.clone())));
        let mm = MerkleMap::from_entries(entries)?;
        Ok(ProtoArc::from_node(Arc::new(
            ProtoNode::new_with_map_scheme(
                RedactionMode::None,
                MapScheme::Radix16V1 { threshold: 0 },
                BTreeMap::from([(field, FieldValue::MerkleMap(Arc::new(mm)))]),
                Vec::new(),
            ),
        )))
    }

    /// Build a `Radix16V1` `ProtoArc` with `num_pages` zero-filled pages of `page_bytes` bytes
    /// each at `field`, using `chunk_size`-byte Merkle chunks inside each page for sub-page
    /// copy-on-write storage and sub-page selective-disclosure proofs.
    pub fn build_empty_chunked(
        field: u32,
        page_bytes: usize,
        chunk_size: usize,
        num_pages: u64,
    ) -> Result<ProtoArc, ArcError> {
        assert!(page_bytes > 0, "pages of no size");
        let cfg = ChunkTreeConfig::new(0, chunk_size, 4)?;
        let zero = TreeBytes::from(vec![0u8; page_bytes]);
        let entries =
            (0..num_pages).map(|pid| (MapKey::Uint(pid), FieldValue::Bytes(zero.clone())));
        let mm = MerkleMap::from_entries_with_chunk_config(entries, cfg)?;
        let node = ProtoNode::with_config_and_scheme(
            NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 0 },
            BTreeMap::from([(field, FieldValue::MerkleMap(Arc::new(mm)))]),
            Vec::new(),
            cfg,
        )?;
        Ok(ProtoArc::from_node(Arc::new(node)))
    }

    /// Split `raw` into `page_bytes`-sized pages (zero-padding the tail page if needed) inside a
    /// `Radix16V1` `ProtoArc` at `field`.
    pub fn build_from_bytes(
        field: u32,
        page_bytes: usize,
        raw: &[u8],
    ) -> Result<ProtoArc, ArcError> {
        assert!(page_bytes > 0, "pages of no size");
        let entries = raw.chunks(page_bytes).enumerate().map(|(pid, chunk)| {
            let mut page = vec![0u8; page_bytes];
            page[..chunk.len()].copy_from_slice(chunk);
            (
                MapKey::Uint(pid as u64),
                FieldValue::Bytes(TreeBytes::from(page)),
            )
        });
        let mm = MerkleMap::from_entries(entries)?;
        Ok(ProtoArc::from_node(Arc::new(
            ProtoNode::new_with_map_scheme(
                RedactionMode::None,
                MapScheme::Radix16V1 { threshold: 0 },
                BTreeMap::from([(field, FieldValue::MerkleMap(Arc::new(mm)))]),
                Vec::new(),
            ),
        )))
    }

    /// Split `raw` into `page_bytes`-sized pages with `chunk_size`-byte Merkle chunks inside each
    /// page for sub-page storage and selective-disclosure proofs.
    pub fn build_from_bytes_chunked(
        field: u32,
        page_bytes: usize,
        chunk_size: usize,
        raw: &[u8],
    ) -> Result<ProtoArc, ArcError> {
        assert!(page_bytes > 0, "pages of no size");
        let cfg = ChunkTreeConfig::new(0, chunk_size, 4)?;
        let entries = raw.chunks(page_bytes).enumerate().map(|(pid, chunk)| {
            let mut page = vec![0u8; page_bytes];
            page[..chunk.len()].copy_from_slice(chunk);
            (
                MapKey::Uint(pid as u64),
                FieldValue::Bytes(TreeBytes::from(page)),
            )
        });
        let mm = MerkleMap::from_entries_with_chunk_config(entries, cfg)?;
        let node = ProtoNode::with_config_and_scheme(
            NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 0 },
            BTreeMap::from([(field, FieldValue::MerkleMap(Arc::new(mm)))]),
            Vec::new(),
            cfg,
        )?;
        Ok(ProtoArc::from_node(Arc::new(node)))
    }

    fn page(&self, number: u64) -> FieldPath {
        FieldPath::new(vec![PathStep::key(self.field, MapKey::Uint(number))])
    }

    /// `range` cut at the page boundaries: page number and range inside the page. `unit` is how many
    /// of the range's units a byte has.
    fn cut(&self, range: Range<u64>, unit: u64) -> impl Iterator<Item = (u64, Range<u64>)> {
        let page = self.page_bytes * unit;
        let numbers = range.start / page..range.end.div_ceil(page);
        numbers.map(move |number| {
            let first = number * page;
            let start = range.start.max(first) - first;
            (number, start..range.end.min(first + page) - first)
        })
    }
}

impl Bytes for Pages<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&self, range: Range<u64>) -> Result<Cow<'_, [u8]>, Refusal> {
        let all = within(&range, self.len)?;
        let mut out = Vec::with_capacity(all.len());
        for (number, part) in self.cut(range, 1) {
            let refused = |why: String| Refusal::new(number * self.page_bytes, why);
            let size = (part.end - part.start) as usize;
            match self.tree.get(&self.page(number)) {
                Ok(None) => out.resize(out.len() + size, 0),
                Ok(Some(FieldValue::Bytes(page))) if page.len() as u64 == self.page_bytes => {
                    out.extend(&page[part.start as usize..part.end as usize]);
                }
                Ok(Some(_)) => return Err(refused(format!("page {number} is not a page"))),
                Err(error) => return Err(refused(format!("page {number}: {error}"))),
            }
        }
        Ok(Cow::Owned(out))
    }

    fn carrier(&self, bits: Range<u64>) -> ByteRegion {
        let mut out = ByteRegion::new();
        for (number, bits) in self.cut(bits, 8) {
            out.add(&self.page(number), bits);
        }
        out
    }

    /// Of each page also where it ends, because one of another length is refused.
    fn read_region(&self, bits: Range<u64>) -> ByteRegion {
        let end = self.page_bytes * 8;
        let mut out = ByteRegion::new();
        for (number, bits) in self.cut(bits, 8) {
            let page = self.page(number);
            out.add(&page, bits);
            out.add(&page, end - 1..end + 1);
        }
        out
    }
}

/// A run of [`Derived`] bytes and the bytes that they were made from.
#[derive(Clone, Debug)]
pub struct Piece {
    /// Its bytes in the derived value.
    pub bytes: Range<u64>,
    /// The bytes that it was made from, in what the value is derived from.
    pub from: Range<u64>,
    /// How many derived bytes are made together, and from how many: `(1, 1)` for a copy, `(3, 4)` for
    /// Base64. For something of which each byte depends on all others, the two whole lengths.
    pub unit: (u64, u64),
    /// What else in the tree decided that these bytes are here: the length of an HTTP chunk, the
    /// entries of a page table.
    pub because: ByteRegion,
}

/// Bytes made from other bytes: found in several places, or in another alphabet.
pub struct Derived<'a> {
    over: &'a dyn Bytes,
    bytes: Vec<u8>,
    pieces: Vec<Piece>,
    end: ByteRegion,
}

impl<'a> Derived<'a> {
    /// The pieces have to follow each other without a gap and give all of `bytes`. `end` is what in the
    /// tree decided that there are no more: a stated length, or every byte up to a delimiter.
    pub fn new(
        over: &'a dyn Bytes,
        bytes: Vec<u8>,
        pieces: Vec<Piece>,
        end: ByteRegion,
    ) -> Result<Self, Refusal> {
        let ends = end;
        let mut end = 0;
        for piece in &pieces {
            if piece.bytes.start != end || piece.unit.0 == 0 || piece.unit.1 == 0 {
                return Err(Refusal::new(end, "the pieces leave a gap"));
            }
            end = piece.bytes.end;
        }
        match end == bytes.len() as u64 {
            true => Ok(Self {
                over,
                bytes,
                pieces,
                end: ends,
            }),
            false => Err(Refusal::new(end, "the pieces do not give all bytes")),
        }
    }

    /// The bits that the part of `bits` in each piece was made from, with the piece.
    fn from(&self, bits: Range<u64>) -> impl Iterator<Item = (&Piece, Range<u64>)> {
        // They follow each other, and there can be one for each byte.
        let first = self
            .pieces
            .partition_point(|piece| piece.bytes.end * 8 <= bits.start);
        let there = self.pieces[first..].iter();
        let there = there.take_while(move |piece| piece.bytes.start * 8 < bits.end);
        there.filter_map(move |piece| {
            let first = piece.bytes.start * 8;
            let (start, end) = (bits.start.max(first), bits.end.min(piece.bytes.end * 8));
            if start >= end {
                return None;
            }
            let from = piece.from.start * 8;
            if piece.unit == (1, 1) {
                return Some((piece, from + start - first..from + end - first));
            }
            let (made, of) = (piece.unit.0 * 8, piece.unit.1 * 8);
            let (start, end) = ((start - first) / made, (end - first).div_ceil(made));
            Some((
                piece,
                from + start * of..(from + end * of).min(piece.from.end * 8),
            ))
        })
    }
}

impl Bytes for Derived<'_> {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read(&self, range: Range<u64>) -> Result<Cow<'_, [u8]>, Refusal> {
        Ok(Cow::Borrowed(&self.bytes[within(&range, self.len())?]))
    }

    fn carrier(&self, bits: Range<u64>) -> ByteRegion {
        let mut out = ByteRegion::new();
        for (_, from) in self.from(bits) {
            out.add_all(&self.over.carrier(from));
        }
        out
    }

    fn read_region(&self, bits: Range<u64>) -> ByteRegion {
        let mut out = ByteRegion::new();
        // A decoder looks past the last byte to see whether it is the last.
        if bits.end > self.len() * 8 {
            out.add_all(&self.end);
        }
        for (piece, from) in self.from(bits) {
            out.add_all(&piece.because);
            out.add_all(&self.over.read_region(from));
        }
        out
    }
}

/// Notes every bit that is read through it, also where the read fails. The length is something to read
/// as well: whoever asks for it has read the end.
pub struct Traced<'a> {
    over: &'a dyn Bytes,
    read: RefCell<ByteRegion>,
}

impl<'a> Traced<'a> {
    pub fn new(over: &'a dyn Bytes) -> Self {
        Self {
            over,
            read: RefCell::default(),
        }
    }

    /// The byte at `at`, or `None` at the end.
    pub fn byte(&self, at: u64) -> Result<Option<u8>, Refusal> {
        match self.has(at + 1) {
            true => Ok(Some(self.read(at..at + 1)?[0])),
            false => Ok(None),
        }
    }

    fn note_the_end(&self) {
        let end = self.over.len() * 8;
        self.note(end..end + 1);
    }

    fn note(&self, bits: Range<u64>) {
        let region = self.over.read_region(bits);
        self.read.borrow_mut().add_all(&region);
    }

    pub fn into_region(self) -> ByteRegion {
        self.read.into_inner()
    }
}

impl Bytes for Traced<'_> {
    fn len(&self) -> u64 {
        self.note_the_end();
        self.over.len()
    }

    fn has(&self, len: u64) -> bool {
        let has = self.over.has(len);
        match has {
            // Fewer bytes would have been noticed by a write to the last of these.
            true if len > 0 => self.note(len * 8 - 1..len * 8),
            true => {}
            false => self.note_the_end(),
        }
        has
    }

    fn read(&self, range: Range<u64>) -> Result<Cow<'_, [u8]>, Refusal> {
        match self.over.has(range.end) {
            true => self.note(range.start * 8..range.end * 8),
            false => self.note_the_end(),
        }
        self.over.read(range)
    }

    fn carrier(&self, bits: Range<u64>) -> ByteRegion {
        self.over.carrier(bits)
    }

    fn read_region(&self, bits: Range<u64>) -> ByteRegion {
        self.over.read_region(bits)
    }
}
