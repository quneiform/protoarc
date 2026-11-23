use std::collections::BTreeMap;
use std::fmt;

use sha2::{Digest as _, Sha256};

use crate::value::{FieldValue, MapKey, Scalar, UnknownField};

/// Hash algorithm tag identifying how a [`TreeHash`] was computed.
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

/// Algorithm-tagged 32-byte **structural tree hash** of a [`crate::ProtoNode`] or leaf.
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
const TAG_MESSAGE: &[u8] = b"protoarc:v1:message";
const TAG_SCALAR: u8 = 0x01;
const TAG_BYTES: u8 = 0x02;
const TAG_STRING: u8 = 0x03;
const TAG_MESSAGE_REF: u8 = 0x04;
const TAG_REPEATED: u8 = 0x05;
const TAG_MAP: u8 = 0x06;
const TAG_UNKNOWN_SECTION: &[u8] = b"protoarc:v1:unknown";

/// Compute the canonical SHA-256 structural [`TreeHash`] of a `ProtoNode`.
///
/// 4-part domain-separated layout:
/// 1. Domain tag (`b"protoarc:v1:message"`).
/// 2. Field count (`u64` little-endian).
/// 3. Fields in ascending protobuf field-number order (explicit presence: default scalar/empty
///    values present in `fields` are hashed directly, distinct from absent fields).
///    Message children contribute `(TAG_MESSAGE_REF, algorithm_tag, child_hash[32])`, so
///    `NodeRef::Hot` and `NodeRef::Cold` produce the exact same parent `TreeHash`.
/// 4. Optional unknown-field section (`b"protoarc:v1:unknown"`, count, raw entries).
pub(crate) fn hash_node(
    fields: &BTreeMap<u32, FieldValue>,
    unknown: &[UnknownField],
) -> TreeHash {
    let mut h = Sha256::new();
    h.update(TAG_MESSAGE);
    h.update((fields.len() as u64).to_le_bytes());

    for (&field_number, value) in fields {
        h.update(field_number.to_le_bytes());
        hash_field_value(&mut h, value);
    }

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

    let out = h.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    TreeHash::sha256(bytes)
}

fn hash_field_value(h: &mut Sha256, value: &FieldValue) {
    match value {
        FieldValue::Scalar(s) => {
            h.update([TAG_SCALAR]);
            hash_scalar(h, s);
        }
        FieldValue::Bytes(b) => {
            h.update([TAG_BYTES]);
            h.update((b.len() as u64).to_le_bytes());
            h.update(b.as_ref());
        }
        #[cfg(feature = "mmap")]
        FieldValue::FrozenBytes(leaf) => {
            let b = leaf.as_bytes();
            h.update([TAG_BYTES]);
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        }
        FieldValue::String(s) => {
            h.update([TAG_STRING]);
            let b = s.as_bytes();
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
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
            for (k, v) in entries {
                hash_map_key(h, k);
                hash_field_value(h, v);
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
            h.update([0x06]);
            // Canonicalize -0.0 to +0.0 and NaN to a single quiet NaN payload.
            let bits = if v == 0.0 {
                0.0f32.to_bits()
            } else if v.is_nan() {
                f32::NAN.to_bits()
            } else {
                v.to_bits()
            };
            h.update(bits.to_le_bytes());
        }
        Scalar::Double(v) => {
            h.update([0x07]);
            let bits = if v == 0.0 {
                0.0f64.to_bits()
            } else if v.is_nan() {
                f64::NAN.to_bits()
            } else {
                v.to_bits()
            };
            h.update(bits.to_le_bytes());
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
