// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(feature = "alloc")]
use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::cmp::Ordering;
use core::fmt;

use crate::error::RuleError;

/// Named hash algorithm tags.
///
/// `Sha256 = 1`, `Blake3 = 2`, and `Keccak256 = 3` are defined; other ids stay unnamed
/// [`AlgorithmId`]s.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum HashAlgorithm {
    /// SHA-256 (32-byte output).
    Sha256 = 1,
    /// BLAKE3 (32-byte output, the default output length).
    Blake3 = 2,
    /// Keccak-256 (32-byte output, Ethereum / Binary Jolt compatible hash primitive).
    Keccak256 = 3,
}

impl HashAlgorithm {
    /// Decode a `HashAlgorithm` from its 1-byte discriminant.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Sha256),
            2 => Some(Self::Blake3),
            3 => Some(Self::Keccak256),
            _ => None,
        }
    }

    /// Short canonical lowercase name for display formatting.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
            Self::Keccak256 => "keccak256",
        }
    }
}

/// How a ProtoArc commits its values, and so what a hidden value becomes.
///
/// The mode is chosen when a ProtoArc is created and fixed for its life. It is part of the
/// root format: every node's domain tag and stored-block magic name it, and `TreeDesc`
/// records it, so a reader given the wrong mode fails verification instead of computing
/// another plausible root.
///
/// - `None`: format v3's body, scalars and small values inline as plaintext. A hidden value
///   can only be omitted, which changes the root. A stub is accepted only where the body
///   already holds a digest (a large `bytes`/`string` value, a message).
/// - `PlainHash`: every field entry, inline list element, list collection chunk and map
///   entry is committed through its own digest, so any of them can be replaced by a digest
///   stub without changing the root. Not private for low-entropy values: the digest of a
///   short value can be searched.
///
/// `SaltedHash` is reserved for a future revision.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RedactionMode {
    None = 0,
    PlainHash = 1,
}

impl RedactionMode {
    /// Decode a mode from its 1-byte discriminant (as `TreeDesc` stores it).
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::PlainHash),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// The mode's name as the spec writes it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::PlainHash => "PLAIN_HASH",
        }
    }
}

impl fmt::Display for RedactionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Opaque non-zero 1-byte algorithm identifier allowing multi-algorithm parameterization
/// beyond the named algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AlgorithmId(u8);

impl AlgorithmId {
    /// Identifier for SHA-256 (`1`).
    pub const SHA256: Self = Self(HashAlgorithm::Sha256 as u8);
    /// Identifier for BLAKE3 (`2`, proposed on `quneiform/protoarc#3`).
    pub const BLAKE3: Self = Self(HashAlgorithm::Blake3 as u8);
    /// Identifier for Keccak-256 (`3`).
    pub const KECCAK256: Self = Self(HashAlgorithm::Keccak256 as u8);

    /// Construct an `AlgorithmId` from a non-zero byte.
    pub const fn from_u8(v: u8) -> Result<Self, RuleError> {
        if v == 0 {
            Err(RuleError::InvalidAlgorithmId(v))
        } else {
            Ok(Self(v))
        }
    }

    /// Raw 1-byte identifier.
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    /// Convert to a named [`HashAlgorithm`] if defined.
    pub const fn try_hash_algorithm(self) -> Option<HashAlgorithm> {
        HashAlgorithm::from_u8(self.0)
    }
}

impl From<HashAlgorithm> for AlgorithmId {
    fn from(alg: HashAlgorithm) -> Self {
        Self(alg as u8)
    }
}

impl fmt::Display for AlgorithmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.try_hash_algorithm() {
            Some(alg) => f.write_str(alg.as_str()),
            None => write!(f, "alg({})", self.0),
        }
    }
}

/// Structural kind of a node, domain-separated in its [`TreeHash`] and stored-block magic.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum NodeKind {
    /// A protobuf message node (domain tag `protoarc:v3:message`, magic `PA3M`).
    #[default]
    Message = 0,
    /// An internal Merkle bucket node (domain tag `protoarc:v3:bucket`, magic `PA3B`).
    Bucket = 1,
}

impl NodeKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Message),
            1 => Some(Self::Bucket),
            _ => None,
        }
    }

    /// Literal domain-separation tag of a mode `NONE` node, fed into the hasher before `body`.
    pub const fn domain_tag(self) -> &'static [u8] {
        self.domain_tag_in(RedactionMode::None)
    }

    /// Literal domain-separation tag of a node under `mode`. Under `PlainHash` the tag is
    /// followed by the node's digest form, not its stored body (`SPEC.md` §4.4).
    pub const fn domain_tag_in(self, mode: RedactionMode) -> &'static [u8] {
        match (self, mode) {
            (Self::Message, RedactionMode::None) => crate::chunk::TAG_MESSAGE,
            (Self::Bucket, RedactionMode::None) => crate::chunk::TAG_BUCKET,
            (Self::Message, RedactionMode::PlainHash) => crate::chunk::TAG_PH_MESSAGE,
            (Self::Bucket, RedactionMode::PlainHash) => crate::chunk::TAG_PH_BUCKET,
        }
    }

    /// 4-byte stored-block magic of a mode `NONE` node, preceding the identical `body`.
    pub const fn block_magic(self) -> &'static [u8; 4] {
        self.block_kind_in(RedactionMode::None).magic()
    }

    /// The stored-block kind of this node under `mode`.
    pub const fn block_kind_in(self, mode: RedactionMode) -> BlockKind {
        match (self, mode) {
            (Self::Message, RedactionMode::None) => BlockKind::Message,
            (Self::Bucket, RedactionMode::None) => BlockKind::Bucket,
            (Self::Message, RedactionMode::PlainHash) => BlockKind::PlainHashMessage,
            (Self::Bucket, RedactionMode::PlainHash) => BlockKind::PlainHashBucket,
        }
    }

    /// Decode `NodeKind` from a 4-byte stored-block magic prefix (`None` for any other block
    /// kind, a format v2 magic or an unknown magic; [`BlockKind::from_magic`] tells them apart).
    pub fn from_block_magic(magic: &[u8]) -> Option<Self> {
        Self::from_node_block_magic_with_mode(magic)
            .ok()
            .map(|(kind, _)| kind)
    }

    /// The node kind a node block's magic names, refusing other block kinds, format v2
    /// magics ([`RuleError::UnsupportedFormatVersion`]) and unknown magics.
    pub fn from_node_block_magic(magic: &[u8]) -> Result<Self, RuleError> {
        Self::from_node_block_magic_with_mode(magic).map(|(kind, _)| kind)
    }

    /// The node kind and redaction mode a node block's magic names.
    pub fn from_node_block_magic_with_mode(
        magic: &[u8],
    ) -> Result<(Self, RedactionMode), RuleError> {
        match BlockKind::from_magic(magic)? {
            BlockKind::Message => Ok((Self::Message, RedactionMode::None)),
            BlockKind::Bucket => Ok((Self::Bucket, RedactionMode::None)),
            BlockKind::PlainHashMessage => Ok((Self::Message, RedactionMode::PlainHash)),
            BlockKind::PlainHashBucket => Ok((Self::Bucket, RedactionMode::PlainHash)),
            _ => Err(RuleError::InvalidMagic),
        }
    }
}

/// Every kind of stored block in commitment format v3, each with its own 4-byte magic.
///
/// Format v3 gave every block kind a new magic (`PA3` and a kind letter), so a v3 reader
/// recognises a format v2 block (`PAB3`, `PABB`, `PABL`, `PABN`, `PABR`) by its magic and
/// refuses it with [`RuleError::UnsupportedFormatVersion`]. The byte chunk blocks keep their
/// v2 layout; their hashes still moved, with the v3 domain tags.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum BlockKind {
    /// A message node: `PA3M || body`.
    Message,
    /// A bucket node: `PA3B || body`.
    Bucket,
    /// A list collection root: `PA3C || leaf_kind:u8 || varint(len) || inner_root[32]`.
    CollectionRoot,
    /// A list collection internal node: `PA3N || varint(k) || child[32]{k}`, `1 <= k <= 4`.
    CollectionNode,
    /// A list collection chunk leaf of scalar and small elements:
    /// `PA3S || varint(n) || value{n}`.
    CollectionChunk,
    /// A `bytes`/`string` chunk leaf: `PA3L || varint(l) || bytes[l]`.
    ByteChunkLeaf,
    /// A `bytes`/`string` chunk internal node: `PA3I || varint(k) || child[32]{k}`.
    ByteChunkNode,
    /// A `bytes`/`string` chunk tree root: `PA3R || varint(total_len) || inner_root[32]`.
    ByteChunkRoot,
    /// A mode `PLAIN_HASH` message node: `PH3M || body`. Its digest is taken
    /// over the body's digest form, not the body itself.
    PlainHashMessage,
    /// A mode `PLAIN_HASH` bucket node: `PH3B || body`.
    PlainHashBucket,
    /// A mode `PLAIN_HASH` list collection root: `PH3C || leaf_kind || varint(len) || inner`.
    PlainHashCollectionRoot,
    /// A mode `PLAIN_HASH` list collection node: `PH3N || varint(k) || child[32]{k}`.
    PlainHashCollectionNode,
    /// A mode `PLAIN_HASH` list collection chunk leaf: `PH3S || varint(n) || value{n}`, where
    /// a value may be a stub; its digest is over the elements' digests.
    PlainHashCollectionChunk,
    /// A mode `PLAIN_HASH` hidden chunk marker: `PH3H || chunk_digest[32]`, stored under
    /// `H(TAG_PH_HIDDEN_CHUNK || chunk_digest)` in place of a hidden chunk's block. It is a
    /// store entry, not part of any digest.
    PlainHashHiddenChunk,
    /// A `PARC3` v2 promoted radix-16 map root (`MapScheme::Radix16V1`):
    /// `PA3X || varint(len) || inner_root[32]`.
    MapRoot,
}

/// The five stored-block magics of format v2, each refused by a v3 reader.
pub const V2_BLOCK_MAGICS: [&[u8; 4]; 5] = [b"PAB3", b"PABB", b"PABL", b"PABN", b"PABR"];

impl BlockKind {
    /// The 4-byte stored-block magic of this block kind.
    pub const fn magic(self) -> &'static [u8; 4] {
        match self {
            Self::Message => b"PA3M",
            Self::Bucket => b"PA3B",
            Self::CollectionRoot => b"PA3C",
            Self::CollectionNode => b"PA3N",
            Self::CollectionChunk => b"PA3S",
            Self::ByteChunkLeaf => b"PA3L",
            Self::ByteChunkNode => b"PA3I",
            Self::ByteChunkRoot => b"PA3R",
            Self::PlainHashMessage => b"PH3M",
            Self::PlainHashBucket => b"PH3B",
            Self::PlainHashCollectionRoot => b"PH3C",
            Self::PlainHashCollectionNode => b"PH3N",
            Self::PlainHashCollectionChunk => b"PH3S",
            Self::PlainHashHiddenChunk => b"PH3H",
            Self::MapRoot => b"PA3X",
        }
    }

    /// The redaction mode a block of this kind belongs to. Byte chunk blocks belong to no
    /// mode (`None` here meaning "any"): a large value's chunk tree is the same in every mode.
    pub const fn mode(self) -> Option<RedactionMode> {
        match self {
            Self::Message
            | Self::Bucket
            | Self::CollectionRoot
            | Self::CollectionNode
            | Self::CollectionChunk
            | Self::MapRoot => Some(RedactionMode::None),
            Self::PlainHashMessage
            | Self::PlainHashBucket
            | Self::PlainHashCollectionRoot
            | Self::PlainHashCollectionNode
            | Self::PlainHashCollectionChunk
            | Self::PlainHashHiddenChunk => Some(RedactionMode::PlainHash),
            Self::ByteChunkLeaf | Self::ByteChunkNode | Self::ByteChunkRoot => None,
        }
    }

    /// The list collection root block kind under `mode`.
    pub const fn collection_root_in(mode: RedactionMode) -> Self {
        match mode {
            RedactionMode::None => Self::CollectionRoot,
            RedactionMode::PlainHash => Self::PlainHashCollectionRoot,
        }
    }

    /// The list collection node block kind under `mode`.
    pub const fn collection_node_in(mode: RedactionMode) -> Self {
        match mode {
            RedactionMode::None => Self::CollectionNode,
            RedactionMode::PlainHash => Self::PlainHashCollectionNode,
        }
    }

    /// The list collection chunk leaf block kind under `mode`.
    pub const fn collection_chunk_in(mode: RedactionMode) -> Self {
        match mode {
            RedactionMode::None => Self::CollectionChunk,
            RedactionMode::PlainHash => Self::PlainHashCollectionChunk,
        }
    }

    /// The block kind a 4-byte magic names. A format v2 magic is refused with
    /// [`RuleError::UnsupportedFormatVersion`] naming version 2; anything else unknown with
    /// [`RuleError::InvalidMagic`].
    pub fn from_magic(magic: &[u8]) -> Result<Self, RuleError> {
        const KINDS: [BlockKind; 15] = [
            BlockKind::Message,
            BlockKind::Bucket,
            BlockKind::CollectionRoot,
            BlockKind::CollectionNode,
            BlockKind::CollectionChunk,
            BlockKind::ByteChunkLeaf,
            BlockKind::ByteChunkNode,
            BlockKind::ByteChunkRoot,
            BlockKind::PlainHashMessage,
            BlockKind::PlainHashBucket,
            BlockKind::PlainHashCollectionRoot,
            BlockKind::PlainHashCollectionNode,
            BlockKind::PlainHashCollectionChunk,
            BlockKind::PlainHashHiddenChunk,
            BlockKind::MapRoot,
        ];
        if let Some(kind) = KINDS.iter().find(|k| k.magic().as_slice() == magic) {
            return Ok(*kind);
        }
        if V2_BLOCK_MAGICS.iter().any(|m| m.as_slice() == magic) {
            return Err(RuleError::UnsupportedFormatVersion { version: 2 });
        }
        Err(RuleError::InvalidMagic)
    }

    /// Split a stored block into its kind and the bytes after the magic.
    pub fn split(block: &[u8]) -> Result<(Self, &[u8]), RuleError> {
        if block.len() < 4 {
            return Err(RuleError::UnexpectedEof);
        }
        let (magic, body) = block.split_at(4);
        Ok((Self::from_magic(magic)?, body))
    }
}

/// Algorithm-tagged 32-byte structural tree hash of a node, collection, or leaf.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TreeHash {
    algorithm: AlgorithmId,
    bytes: [u8; 32],
}

impl TreeHash {
    /// All-zero SHA-256 sentinel hash.
    pub const ZERO: Self = Self::sha256([0u8; 32]);

    /// Construct a SHA-256 `TreeHash` from raw 32-byte digest output.
    pub const fn sha256(bytes: [u8; 32]) -> Self {
        Self {
            algorithm: AlgorithmId::SHA256,
            bytes,
        }
    }

    /// Construct a `TreeHash` with an explicit [`HashAlgorithm`] tag and 32-byte payload.
    pub const fn new(algorithm: HashAlgorithm, bytes: [u8; 32]) -> Self {
        Self {
            algorithm: AlgorithmId(algorithm as u8),
            bytes,
        }
    }

    /// Construct a `TreeHash` with an explicit [`AlgorithmId`] and 32-byte payload.
    pub const fn with_algorithm_id(algorithm: AlgorithmId, bytes: [u8; 32]) -> Self {
        Self { algorithm, bytes }
    }

    /// Returns the named [`HashAlgorithm`] if defined (`Sha256`), or `None` for unnamed IDs.
    pub const fn try_algorithm(&self) -> Option<HashAlgorithm> {
        self.algorithm.try_hash_algorithm()
    }

    /// Returns the named [`HashAlgorithm`] for SHA-256 hashes.
    ///
    /// # Panics
    /// Panics if this `TreeHash` carries an unnamed custom [`AlgorithmId`]; use
    /// [`Self::try_algorithm`] or [`Self::algorithm_id`] when handling non-SHA-256 IDs.
    pub const fn algorithm(&self) -> HashAlgorithm {
        match self.algorithm.try_hash_algorithm() {
            Some(alg) => alg,
            None => panic!("TreeHash holds an unnamed AlgorithmId; use algorithm_id()"),
        }
    }

    /// Returns the [`AlgorithmId`] used to compute this `TreeHash`.
    pub const fn algorithm_id(&self) -> AlgorithmId {
        self.algorithm
    }

    /// The raw 32-byte hash output.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl fmt::Debug for TreeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TreeHash({}:", self.algorithm)?;
        for b in &self.bytes[..6] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

impl fmt::Display for TreeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.algorithm)?;
        for b in &self.bytes {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Protobuf scalar value.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Scalar {
    Bool(bool),
    Int32(i32),
    Int64(i64),
    Uint32(u32),
    Uint64(u64),
    Float(f32),
    Double(f64),
    Enum(i32),
}

impl Scalar {
    /// Returns `true` if this scalar equals its canonical implicit-presence default value.
    ///
    /// For `Float` and `Double`, only all-bits-zero (`+0.0`) is the default; `-0.0` and
    /// NaN bit patterns are non-default values.
    pub fn is_default(&self) -> bool {
        match *self {
            Self::Bool(v) => !v,
            Self::Int32(v) => v == 0,
            Self::Int64(v) => v == 0,
            Self::Uint32(v) => v == 0,
            Self::Uint64(v) => v == 0,
            Self::Float(v) => v.to_bits() == 0,
            Self::Double(v) => v.to_bits() == 0,
            Self::Enum(v) => v == 0,
        }
    }
}

/// 1-byte field value kind tag `k` in the unified `body` layout (`0x01..=0x11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FieldKindTag {
    Bool = 0x01,
    Int32 = 0x02,
    Int64 = 0x03,
    Uint32 = 0x04,
    Uint64 = 0x05,
    Float = 0x06,
    Double = 0x07,
    Enum = 0x08,
    BytesInline = 0x09,
    BytesTree = 0x0A,
    StringInline = 0x0B,
    StringTree = 0x0C,
    Message = 0x0D,
    Repeated = 0x0E,
    Map = 0x0F,
    /// A repeated field above the inline threshold, committed as a 4-ary Merkle collection:
    /// `varint(len) || collection_root[32]` (format v3).
    Collection = 0x10,
    /// A hidden value in a mode `PLAIN_HASH` stored block: `k:u8 || digest[32]`, where `k` is
    /// the hidden value's kind and `digest` its value digest. Never in a hash
    /// preimage, never under mode `NONE`, and never for a kind whose payload is already a
    /// digest (`BytesTree`, `StringTree`, `Message`), which is written as that kind.
    Stub = 0x11,
    /// A map field above the inline threshold under `PARC3` v2 (`MapProfile::Radix16`),
    /// committed as a compact 16-way radix `MerkleMap`: `varint(len) || map_root[32]`.
    MapCollection = 0x12,
}

impl FieldKindTag {
    pub const fn from_u8(v: u8) -> Result<Self, RuleError> {
        match v {
            0x01 => Ok(Self::Bool),
            0x02 => Ok(Self::Int32),
            0x03 => Ok(Self::Int64),
            0x04 => Ok(Self::Uint32),
            0x05 => Ok(Self::Uint64),
            0x06 => Ok(Self::Float),
            0x07 => Ok(Self::Double),
            0x08 => Ok(Self::Enum),
            0x09 => Ok(Self::BytesInline),
            0x0A => Ok(Self::BytesTree),
            0x0B => Ok(Self::StringInline),
            0x0C => Ok(Self::StringTree),
            0x0D => Ok(Self::Message),
            0x0E => Ok(Self::Repeated),
            0x0F => Ok(Self::Map),
            0x10 => Ok(Self::Collection),
            0x11 => Ok(Self::Stub),
            0x12 => Ok(Self::MapCollection),
            _ => Err(RuleError::InvalidFieldKindTag(v)),
        }
    }

    /// `true` for the kinds whose payload is a digest (`BytesTree`, `StringTree`,
    /// `Message`): a stub of one of these is the same bytes as the value, in every mode.
    pub const fn is_digest_kind(self) -> bool {
        matches!(self, Self::BytesTree | Self::StringTree | Self::Message)
    }

    /// `true` for the kinds a list element or map value can have (no lists, maps,
    /// collections or stub markers).
    pub const fn is_element_kind(self) -> bool {
        !matches!(
            self,
            Self::Repeated | Self::Map | Self::Collection | Self::Stub
        )
    }
}

/// 1-byte map key tag in the unified `body` layout (`0x01..=0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MapKeyTag {
    Bool = 0x01,
    Int = 0x02,
    Uint = 0x03,
    String = 0x04,
}

impl MapKeyTag {
    pub const fn from_u8(v: u8) -> Result<Self, RuleError> {
        match v {
            0x01 => Ok(Self::Bool),
            0x02 => Ok(Self::Int),
            0x03 => Ok(Self::Uint),
            0x04 => Ok(Self::String),
            _ => Err(RuleError::InvalidMapKeyTag(v)),
        }
    }
}

/// Zero-copy borrowed canonical protobuf map key.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MapKeyRef<'a> {
    Bool(bool),
    Int(i64),
    Uint(u64),
    String(&'a str),
}

impl MapKeyRef<'_> {
    #[inline]
    pub const fn discriminant_rank(&self) -> u8 {
        match self {
            Self::Bool(_) => 0,
            Self::Int(_) => 1,
            Self::Uint(_) => 2,
            Self::String(_) => 3,
        }
    }
}

impl Ord for MapKeyRef<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::Uint(a), Self::Uint(b)) => a.cmp(b),
            (Self::String(a), Self::String(b)) => a.cmp(b),
            _ => self.discriminant_rank().cmp(&other.discriminant_rank()),
        }
    }
}

impl PartialOrd for MapKeyRef<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Owned canonical protobuf map key (ordered deterministically for canonical hashing).
#[cfg(feature = "alloc")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MapKey {
    Bool(bool),
    Int(i64),
    Uint(u64),
    String(String),
}

#[cfg(feature = "alloc")]
impl MapKey {
    /// Borrow this key as a [`MapKeyRef`].
    pub fn as_ref(&self) -> MapKeyRef<'_> {
        match self {
            Self::Bool(v) => MapKeyRef::Bool(*v),
            Self::Int(v) => MapKeyRef::Int(*v),
            Self::Uint(v) => MapKeyRef::Uint(*v),
            Self::String(s) => MapKeyRef::String(s.as_str()),
        }
    }

    #[cfg(feature = "alloc")]
    pub fn to_owned_from_ref(r: MapKeyRef<'_>) -> Self {
        match r {
            MapKeyRef::Bool(v) => Self::Bool(v),
            MapKeyRef::Int(v) => Self::Int(v),
            MapKeyRef::Uint(v) => Self::Uint(v),
            MapKeyRef::String(s) => Self::String(s.to_owned()),
        }
    }
}

#[cfg(feature = "alloc")]
impl From<bool> for MapKey {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

#[cfg(feature = "alloc")]
impl From<i64> for MapKey {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

#[cfg(feature = "alloc")]
impl From<i32> for MapKey {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

#[cfg(feature = "alloc")]
impl From<u64> for MapKey {
    fn from(v: u64) -> Self {
        Self::Uint(v)
    }
}

#[cfg(feature = "alloc")]
impl From<u32> for MapKey {
    fn from(v: u32) -> Self {
        Self::Uint(u64::from(v))
    }
}

#[cfg(feature = "alloc")]
impl From<&str> for MapKey {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

#[cfg(feature = "alloc")]
impl From<String> for MapKey {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

/// Protobuf wire type (for unknown-field preservation and wire encoding).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    Fixed32 = 5,
}

impl WireType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Varint),
            1 => Some(Self::Fixed64),
            2 => Some(Self::LengthDelimited),
            5 => Some(Self::Fixed32),
            _ => None,
        }
    }
}

/// Preserved unknown field in wire order for faithful raw wire round-trips.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UnknownField {
    pub field_number: u32,
    pub wire_type: WireType,
    pub raw_bytes: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl UnknownField {
    pub fn new(field_number: u32, wire_type: WireType, raw_bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            field_number,
            wire_type,
            raw_bytes: raw_bytes.into(),
        }
    }
}

/// Element selector on a repeated or map field: the in-memory form of the `subscript` oneof of
/// protoarc's `protoarc.FieldPathElement` (`proto/protoarc/path.proto`).
///
/// `Index` and `Key` name exactly one element or entry. `Wildcard` and `Range` name a set of
/// positions and are for reading (masks); every operation that resolves exactly one target
/// (Diff edits, drafts, proofs, hydration, element reads) refuses them by name.
///
/// The enum is exhaustive on purpose: a new kind breaks every match on it, so each site that
/// resolves one target has to say what it does with the new kind.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Subscript {
    /// One list position (`index`, field 6).
    Index(usize),
    /// One map entry (`bool_key` / `int_key` / `uint_key` / `string_key`, fields 7-10).
    Key(MapKey),
    /// Every element of a list or every entry of a map (`wildcard`, field 11).
    Wildcard,
    /// A run of list positions (`range`, field 12).
    Range(IndexRange),
}

/// The kind of a [`Subscript`], without its payload; used to name a refused subscript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SubscriptKind {
    Index,
    Key,
    Wildcard,
    Range,
}

impl fmt::Display for SubscriptKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Index => "index",
            Self::Key => "map key",
            Self::Wildcard => "wildcard",
            Self::Range => "range",
        })
    }
}

#[cfg(feature = "alloc")]
impl Subscript {
    pub fn kind(&self) -> SubscriptKind {
        match self {
            Self::Index(_) => SubscriptKind::Index,
            Self::Key(_) => SubscriptKind::Key,
            Self::Wildcard => SubscriptKind::Wildcard,
            Self::Range(_) => SubscriptKind::Range,
        }
    }

    /// `true` for a subscript that names exactly one element or entry (`Index`, `Key`).
    pub fn is_exact(&self) -> bool {
        match self {
            Self::Index(_) | Self::Key(_) => true,
            Self::Wildcard | Self::Range(_) => false,
        }
    }
}

/// Positions of a list of length `len` (`protoarc.IndexRange`).
///
/// An absent `start` is 0 and an absent `end` is `len`. A negative `start` or `end` counts from
/// the end (offset + `len`), as in Python; both are then clamped to `[0, len]`. The range covers
/// `start` up to `end`, including `end` when `inclusive` is set. A range whose start is at or
/// past its end after resolution is empty, not an error. Positions always refer to the list as
/// stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct IndexRange {
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub inclusive: bool,
}

impl IndexRange {
    /// The positions this range covers in a list of length `len`, as a half-open range with
    /// `start <= end <= len`.
    pub fn resolve(&self, len: usize) -> core::ops::Range<usize> {
        // i128 holds every i64 offset plus every usize length without overflow.
        let n = len as i128;
        let from_end = |v: i64| {
            let v = i128::from(v);
            if v < 0 { v + n } else { v }
        };
        let start = self.start.map_or(0, from_end).clamp(0, n);
        let end = match self.end {
            None => n,
            Some(e) => (from_end(e) + i128::from(self.inclusive)).clamp(0, n),
        };
        let end = end.max(start);
        // Both are in [0, len] after clamping, so they fit in usize.
        (start as usize)..(end as usize)
    }
}

/// Text form: `2..5`, `2..=4`, `-10..`, `..3`, `..`.
impl fmt::Display for IndexRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(s) = self.start {
            write!(f, "{s}")?;
        }
        f.write_str(if self.inclusive { "..=" } else { ".." })?;
        if let Some(e) = self.end {
            write!(f, "{e}")?;
        }
        Ok(())
    }
}

/// Half-open `[start, end)` or open-ended `[start, ∞)` byte slice within a `bytes` or `string`
/// value (`protoarc.ByteRange`).
///
/// When `end` is `None`, the range extends through EOF (and any bytes appended by a
/// length-extending edit). When `end` is `Some(e)` with `e <= start`, the range is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ByteRange {
    pub start: u64,
    pub end: Option<u64>,
}

impl ByteRange {
    /// Construct a byte range `[start, end)` (or `[start, ∞)` when `end` is `None`).
    pub const fn new(start: u64, end: Option<u64>) -> Self {
        Self { start, end }
    }

    /// Construct a bounded half-open byte range `[start, end)`.
    pub const fn bounded(start: u64, end: u64) -> Self {
        Self {
            start,
            end: Some(end),
        }
    }

    /// Construct an open-ended byte range `[start, ∞)`.
    pub const fn from(start: u64) -> Self {
        Self { start, end: None }
    }

    /// Full byte buffer `[0, ∞)`.
    pub const fn all() -> Self {
        Self {
            start: 0,
            end: None,
        }
    }

    /// Returns `true` when this range covers zero bytes (`end <= Some(start)`).
    pub const fn is_empty(&self) -> bool {
        match self.end {
            Some(e) => e <= self.start,
            None => false,
        }
    }

    /// Exact byte length if bounded, or `None` if open-ended.
    pub const fn len(&self) -> Option<u64> {
        match self.end {
            Some(e) => Some(e.saturating_sub(self.start)),
            None => None,
        }
    }

    /// Returns `true` if `offset` falls within this byte range.
    pub const fn contains_offset(&self, offset: u64) -> bool {
        if offset < self.start {
            return false;
        }
        match self.end {
            Some(e) => offset < e,
            None => true,
        }
    }

    /// Returns `true` if `self` and `other` share at least one byte offset.
    pub const fn overlaps(&self, other: Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        let left_before_right_end = match other.end {
            Some(e2) => self.start < e2,
            None => true,
        };
        let right_before_left_end = match self.end {
            Some(e1) => other.start < e1,
            None => true,
        };
        left_before_right_end && right_before_left_end
    }

    /// Returns `true` if every byte offset in `other` is contained in `self` (`other ⊆ self`).
    pub const fn covers(&self, other: Self) -> bool {
        if other.is_empty() {
            return true;
        }
        if self.is_empty() || self.start > other.start {
            return false;
        }
        match (self.end, other.end) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(e1), Some(e2)) => e2 <= e1,
        }
    }

    /// Intersection `self ∩ other`, or `None` if disjoint or empty.
    pub fn intersect(&self, other: Self) -> Option<Self> {
        if !self.overlaps(other) {
            return None;
        }
        let start = self.start.max(other.start);
        let end = match (self.end, other.end) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let out = Self { start, end };
        (!out.is_empty()).then_some(out)
    }

    /// Resolve this byte range against a concrete byte length `len`, clamping to `[0, len]`.
    pub fn resolve(&self, len: usize) -> core::ops::Range<usize> {
        let len_u64 = len as u64;
        let start = self.start.min(len_u64) as usize;
        let end = match self.end {
            Some(e) => e.min(len_u64) as usize,
            None => len,
        }
        .max(start);
        start..end
    }
}

/// Text form: `64..128`, `64..`, `0..`.
impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..", self.start)?;
        if let Some(e) = self.end {
            write!(f, "{e}")?;
        }
        Ok(())
    }
}

/// One step in a protobuf field path: a field number with an optional subscript and an
/// optional terminal [`ByteRange`] for addressing a slice inside a `bytes` or `string` value.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PathStep {
    pub field_number: u32,
    pub subscript: Option<Subscript>,
    pub byte_range: Option<ByteRange>,
}

#[cfg(feature = "alloc")]
impl PathStep {
    pub fn field(field_number: u32) -> Self {
        Self {
            field_number,
            subscript: None,
            byte_range: None,
        }
    }

    pub fn index(field_number: u32, index: usize) -> Self {
        Self {
            field_number,
            subscript: Some(Subscript::Index(index)),
            byte_range: None,
        }
    }

    pub fn key(field_number: u32, key: impl Into<MapKey>) -> Self {
        Self {
            field_number,
            subscript: Some(Subscript::Key(key.into())),
            byte_range: None,
        }
    }

    pub fn wildcard(field_number: u32) -> Self {
        Self {
            field_number,
            subscript: Some(Subscript::Wildcard),
            byte_range: None,
        }
    }

    pub fn range(field_number: u32, range: IndexRange) -> Self {
        Self {
            field_number,
            subscript: Some(Subscript::Range(range)),
            byte_range: None,
        }
    }

    /// Construct a step selecting a byte slice of a direct `bytes`/`string` field.
    pub fn byte_range(field_number: u32, range: ByteRange) -> Self {
        Self {
            field_number,
            subscript: None,
            byte_range: Some(range),
        }
    }

    /// Attach a byte-range slice to an existing step (for example `PathStep::key(1, 42u64).with_byte_range(...)`
    /// or `PathStep::wildcard(1).with_byte_range(...)`).
    pub fn with_byte_range(mut self, range: ByteRange) -> Self {
        self.byte_range = Some(range);
        self
    }

    /// The kind of this step's subscript when it names a set of positions (wildcard, range).
    pub fn inexact(&self) -> Option<SubscriptKind> {
        self.subscript
            .as_ref()
            .filter(|s| !s.is_exact())
            .map(Subscript::kind)
    }
}

/// A numbered protobuf field path: the in-memory form of `protoarc.FieldPath`
/// (`proto/protoarc/path.proto`), which keeps `buf.validate.FieldPath`'s wire numbers.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FieldPath {
    steps: Vec<PathStep>,
}

#[cfg(feature = "alloc")]
impl FieldPath {
    pub fn new(steps: Vec<PathStep>) -> Self {
        Self { steps }
    }

    /// Convenience constructor for a path of plain field numbers (no subscripts).
    pub fn fields(numbers: &[u32]) -> Self {
        Self {
            steps: numbers.iter().copied().map(PathStep::field).collect(),
        }
    }

    pub fn steps(&self) -> &[PathStep] {
        &self.steps
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Returns `true` if any step carries a [`ByteRange`].
    pub fn has_byte_range(&self) -> bool {
        self.steps.iter().any(|s| s.byte_range.is_some())
    }

    /// The [`ByteRange`] on the terminal step, if present.
    pub fn terminal_byte_range(&self) -> Option<ByteRange> {
        self.steps.last().and_then(|s| s.byte_range)
    }

    /// Clone this path with `byte_range` cleared on every step (addressing the whole value).
    pub fn without_byte_range(&self) -> Self {
        Self {
            steps: self
                .steps
                .iter()
                .map(|s| PathStep {
                    field_number: s.field_number,
                    subscript: s.subscript.clone(),
                    byte_range: None,
                })
                .collect(),
        }
    }

    /// The field number and kind of the first step whose subscript names a set of positions
    /// (wildcard, range), or `None` when every step names at most one target.
    pub fn first_inexact(&self) -> Option<(u32, SubscriptKind)> {
        self.steps
            .iter()
            .find_map(|s| s.inexact().map(|k| (s.field_number, k)))
    }

    /// Returns `true` if `self` and `other` overlap — i.e., one is a prefix of the other and
    /// any byte ranges on matching steps intersect.
    ///
    /// A wildcard or range step overlaps any subscript on the same field: a range cannot be
    /// resolved without the list's length, so the answer is conservative.
    pub fn overlaps(&self, other: &FieldPath) -> bool {
        for (a, b) in self.steps.iter().zip(other.steps.iter()) {
            if a.field_number != b.field_number {
                return false;
            }
            if let (Some(sa), Some(sb)) = (&a.subscript, &b.subscript)
                && sa.is_exact()
                && sb.is_exact()
                && sa != sb
            {
                return false;
            }
            match (a.byte_range, b.byte_range) {
                (Some(ra), Some(rb)) => {
                    if !ra.overlaps(rb) {
                        return false;
                    }
                }
                (Some(r), None) | (None, Some(r)) => {
                    if r.is_empty() {
                        return false;
                    }
                }
                (None, None) => {}
            }
        }
        true
    }
}
