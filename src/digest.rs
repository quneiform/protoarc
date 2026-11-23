use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use sha2::{Digest as _, Sha256};

use crate::proof::ProofValue;
use crate::value::{FieldValue, MapKey, Scalar, UnknownField};

/// Hash algorithm tag identifying how a [`TreeHash`] was computed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum HashAlgorithm {
    /// SHA-256 (32-byte output).
    Sha256 = 1,
}

impl HashAlgorithm {
    /// Decode a `HashAlgorithm` from its 1-byte discriminant.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Sha256),
            _ => None,
        }
    }

    /// Short canonical lowercase name for display formatting.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
        }
    }
}

/// Structural kind of a [`crate::ProtoNode`], domain-separated in its [`TreeHash`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum NodeKind {
    /// A protobuf message node (domain tag `protoarc:v2:message`).
    #[default]
    Message = 0,
    /// An internal 4-ary Merkle collection bucket node (domain tag `protoarc:v2:bucket`).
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
}

/// Algorithm-tagged 32-byte **structural tree hash** of a [`crate::ProtoNode`], collection,
/// or leaf.
///
/// A `TreeHash` commits to the decoded structural tree (field numbers, values, child
/// `TreeHash`es, and preserved unknown fields) — it is **never** a hash of raw protobuf
/// wire bytes. Two wire encodings of the same message with reordered fields decode via
/// [`crate::ProtoArc::from_wire`] to identical `ProtoNode`s and therefore the exact same
/// `TreeHash`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreeHash {
    algorithm: HashAlgorithm,
    bytes: [u8; 32],
}

impl TreeHash {
    /// All-zero SHA-256 sentinel hash.
    pub const ZERO: Self = Self::sha256([0u8; 32]);

    /// Construct a SHA-256 `TreeHash` from raw 32-byte digest output.
    pub const fn sha256(bytes: [u8; 32]) -> Self {
        Self {
            algorithm: HashAlgorithm::Sha256,
            bytes,
        }
    }

    /// Construct a `TreeHash` with an explicit algorithm tag and 32-byte payload.
    pub const fn new(algorithm: HashAlgorithm, bytes: [u8; 32]) -> Self {
        Self { algorithm, bytes }
    }

    /// The hash algorithm used to compute this `TreeHash`.
    pub const fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// The raw 32-byte hash output.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl fmt::Debug for TreeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TreeHash({}:", self.algorithm.as_str())?;
        for b in &self.bytes[..6] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

impl fmt::Display for TreeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.algorithm.as_str())?;
        for b in &self.bytes {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

// Domain tags ensuring distinct structural kinds can never collide.
const TAG_MESSAGE: &[u8] = b"protoarc:v2:message";
const TAG_BUCKET: &[u8] = b"protoarc:v2:bucket";
const TAG_COLLECTION: &[u8] = b"protoarc:v2:collection";
const TAG_BYTES_LEAF: &[u8] = b"protoarc:v2:bytes";
const TAG_STRING_LEAF: &[u8] = b"protoarc:v2:string";
const TAG_UNKNOWN_SECTION: &[u8] = b"protoarc:v2:unknown";

const TAG_SCALAR: u8 = 0x01;
const TAG_BYTES: u8 = 0x02;
const TAG_STRING: u8 = 0x03;
const TAG_MESSAGE_REF: u8 = 0x04;
const TAG_REPEATED: u8 = 0x05;
const TAG_MAP: u8 = 0x06;

/// Compute the domain-separated SHA-256 [`TreeHash`] of a `bytes` leaf (`protoarc:v2:bytes`).
pub fn hash_bytes_leaf(bytes: &[u8]) -> TreeHash {
    let mut h = Sha256::new();
    h.update(TAG_BYTES_LEAF);
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
    finalize_sha256(h)
}

/// Compute the domain-separated SHA-256 [`TreeHash`] of a `string` leaf (`protoarc:v2:string`).
pub fn hash_string_leaf(s: &str) -> TreeHash {
    let mut h = Sha256::new();
    h.update(TAG_STRING_LEAF);
    let b = s.as_bytes();
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
    finalize_sha256(h)
}

/// Compute the domain-separated root [`TreeHash`] of a [`crate::MerkleCollection`],
/// committing to both its leaf count `len` and optional inner tree root hash.
pub fn hash_collection_root(len: usize, root_hash: Option<TreeHash>) -> TreeHash {
    let mut h = Sha256::new();
    h.update(TAG_COLLECTION);
    h.update((len as u64).to_le_bytes());
    match root_hash {
        None => h.update([0u8]),
        Some(root) => {
            h.update([1u8, root.algorithm() as u8]);
            h.update(root.as_bytes());
        }
    }
    finalize_sha256(h)
}

fn finalize_sha256(h: Sha256) -> TreeHash {
    let out = h.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    TreeHash::sha256(bytes)
}

fn domain_tag_for_kind(kind: NodeKind) -> &'static [u8] {
    match kind {
        NodeKind::Message => TAG_MESSAGE,
        NodeKind::Bucket => TAG_BUCKET,
    }
}

/// Compute the canonical SHA-256 structural [`TreeHash`] of a `ProtoNode`, reusing
/// precomputed leaf digests for unchanged `Bytes`/`String` fields when available.
///
/// 4-part domain-separated layout:
/// 1. Domain tag (`b"protoarc:v2:message"` or `b"protoarc:v2:bucket"`).
/// 2. Field count (`u64` little-endian).
/// 3. Fields in ascending protobuf field-number order.
///    - `Bytes` and `String` leaves enter by their domain-separated 32-byte digest
///      (`protoarc:v2:bytes` / `protoarc:v2:string`).
///    - `Float` and `Double` scalars are hashed by exact IEEE-754 bits (`to_bits()`).
///    - Message children contribute `(TAG_MESSAGE_REF, algorithm_tag, child_hash[32])`, so
///      `NodeRef::Hot` and `NodeRef::Cold` produce the exact same parent `TreeHash`.
/// 4. Optional unknown-field section (`b"protoarc:v2:unknown"`, count, raw entries).
pub(crate) fn hash_node_with_cache(
    kind: NodeKind,
    fields: &BTreeMap<u32, FieldValue>,
    unknown: &[UnknownField],
    prev_fields: Option<&BTreeMap<u32, FieldValue>>,
    prev_leaf_digests: Option<&BTreeMap<u32, TreeHash>>,
) -> (TreeHash, Option<Arc<BTreeMap<u32, TreeHash>>>) {
    let mut h = Sha256::new();
    h.update(domain_tag_for_kind(kind));
    h.update((fields.len() as u64).to_le_bytes());

    let mut leaf_digests: Option<BTreeMap<u32, TreeHash>> = None;

    for (&field_number, value) in fields {
        h.update(field_number.to_le_bytes());
        match value {
            FieldValue::Bytes(b) => {
                let cached =
                    prev_fields
                        .and_then(|pf| pf.get(&field_number))
                        .and_then(|prev_val| match prev_val {
                            FieldValue::Bytes(old_b)
                                if old_b.as_ptr() == b.as_ptr() && old_b.len() == b.len() =>
                            {
                                prev_leaf_digests.and_then(|d| d.get(&field_number).copied())
                            }
                            _ => None,
                        });
                let leaf_hash = cached.unwrap_or_else(|| hash_bytes_leaf(b));
                leaf_digests
                    .get_or_insert_with(BTreeMap::new)
                    .insert(field_number, leaf_hash);
                h.update([TAG_BYTES, leaf_hash.algorithm() as u8]);
                h.update(leaf_hash.as_bytes());
            }
            FieldValue::String(s) => {
                let cached =
                    prev_fields
                        .and_then(|pf| pf.get(&field_number))
                        .and_then(|prev_val| match prev_val {
                            FieldValue::String(old_s) if Arc::ptr_eq(old_s, s) => {
                                prev_leaf_digests.and_then(|d| d.get(&field_number).copied())
                            }
                            _ => None,
                        });
                let leaf_hash = cached.unwrap_or_else(|| hash_string_leaf(s));
                leaf_digests
                    .get_or_insert_with(BTreeMap::new)
                    .insert(field_number, leaf_hash);
                h.update([TAG_STRING, leaf_hash.algorithm() as u8]);
                h.update(leaf_hash.as_bytes());
            }
            other => hash_field_value(&mut h, other),
        }
    }

    hash_unknown_section(&mut h, unknown);
    (finalize_sha256(h), leaf_digests.map(Arc::new))
}

/// Compute the structural [`TreeHash`] of a `ProtoNode` from [`ProofValue`] fields
/// (used by [`crate::verify_proof`]).
pub(crate) fn hash_proof_node(
    kind: NodeKind,
    fields: &BTreeMap<u32, ProofValue>,
    unknown: &[UnknownField],
) -> TreeHash {
    let mut h = Sha256::new();
    h.update(domain_tag_for_kind(kind));
    h.update((fields.len() as u64).to_le_bytes());

    for (&field_number, value) in fields {
        h.update(field_number.to_le_bytes());
        hash_proof_value(&mut h, value);
    }

    hash_unknown_section(&mut h, unknown);
    finalize_sha256(h)
}

fn hash_unknown_section(h: &mut Sha256, unknown: &[UnknownField]) {
    if !unknown.is_empty() {
        h.update(TAG_UNKNOWN_SECTION);
        h.update((unknown.len() as u64).to_le_bytes());
        for u in unknown {
            h.update(u.field_number.to_le_bytes());
            h.update([u.wire_type as u8]);
            h.update((u.raw_bytes.len() as u64).to_le_bytes());
            h.update(&u.raw_bytes);
        }
    }
}

fn hash_field_value(h: &mut Sha256, value: &FieldValue) {
    match value {
        FieldValue::Scalar(s) => {
            h.update([TAG_SCALAR]);
            hash_scalar(h, s);
        }
        FieldValue::Bytes(b) => {
            let leaf_hash = hash_bytes_leaf(b);
            h.update([TAG_BYTES, leaf_hash.algorithm() as u8]);
            h.update(leaf_hash.as_bytes());
        }
        FieldValue::String(s) => {
            let leaf_hash = hash_string_leaf(s);
            h.update([TAG_STRING, leaf_hash.algorithm() as u8]);
            h.update(leaf_hash.as_bytes());
        }
        FieldValue::Message(node_ref) => {
            let child_hash = node_ref.tree_hash();
            h.update([TAG_MESSAGE_REF, child_hash.algorithm() as u8]);
            h.update(child_hash.as_bytes());
        }
        FieldValue::Repeated(items) => {
            h.update([TAG_REPEATED]);
            h.update((items.len() as u64).to_le_bytes());
            for item in items.iter() {
                hash_field_value(h, item);
            }
        }
        FieldValue::Map(entries) => {
            h.update([TAG_MAP]);
            h.update((entries.len() as u64).to_le_bytes());
            for (k, v) in entries.iter() {
                hash_map_key(h, k);
                hash_field_value(h, v);
            }
        }
    }
}

fn hash_proof_value(h: &mut Sha256, value: &ProofValue) {
    match value {
        ProofValue::Scalar(s) => {
            h.update([TAG_SCALAR]);
            hash_scalar(h, s);
        }
        ProofValue::BytesDigest(leaf_hash) => {
            h.update([TAG_BYTES, leaf_hash.algorithm() as u8]);
            h.update(leaf_hash.as_bytes());
        }
        ProofValue::StringDigest(leaf_hash) => {
            h.update([TAG_STRING, leaf_hash.algorithm() as u8]);
            h.update(leaf_hash.as_bytes());
        }
        ProofValue::MessageDigest(child_hash) => {
            h.update([TAG_MESSAGE_REF, child_hash.algorithm() as u8]);
            h.update(child_hash.as_bytes());
        }
        ProofValue::Repeated(items) => {
            h.update([TAG_REPEATED]);
            h.update((items.len() as u64).to_le_bytes());
            for item in items {
                hash_proof_value(h, item);
            }
        }
        ProofValue::Map(entries) => {
            h.update([TAG_MAP]);
            h.update((entries.len() as u64).to_le_bytes());
            for (k, v) in entries {
                hash_map_key(h, k);
                hash_proof_value(h, v);
            }
        }
    }
}

fn hash_scalar(h: &mut Sha256, s: &Scalar) {
    match *s {
        Scalar::Bool(v) => {
            h.update([0x01, u8::from(v)]);
        }
        Scalar::Int32(v) => {
            h.update([0x02]);
            h.update(v.to_le_bytes());
        }
        Scalar::Int64(v) => {
            h.update([0x03]);
            h.update(v.to_le_bytes());
        }
        Scalar::Uint32(v) => {
            h.update([0x04]);
            h.update(v.to_le_bytes());
        }
        Scalar::Uint64(v) => {
            h.update([0x05]);
            h.update(v.to_le_bytes());
        }
        Scalar::Float(v) => {
            // Exact IEEE-754 bits: no -0.0 or NaN payload folding.
            h.update([0x06]);
            h.update(v.to_bits().to_le_bytes());
        }
        Scalar::Double(v) => {
            // Exact IEEE-754 bits: no -0.0 or NaN payload folding.
            h.update([0x07]);
            h.update(v.to_bits().to_le_bytes());
        }
        Scalar::Enum(v) => {
            h.update([0x08]);
            h.update(v.to_le_bytes());
        }
    }
}

fn hash_map_key(h: &mut Sha256, k: &MapKey) {
    match k {
        MapKey::Bool(v) => h.update([0x01, u8::from(*v)]),
        MapKey::Int(v) => {
            h.update([0x02]);
            h.update(v.to_le_bytes());
        }
        MapKey::Uint(v) => {
            h.update([0x03]);
            h.update(v.to_le_bytes());
        }
        MapKey::String(s) => {
            h.update([0x04]);
            let b = s.as_bytes();
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        }
    }
}
