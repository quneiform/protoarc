use std::collections::BTreeMap;
use std::fmt;

use sha2::{Digest as _, Sha256};

use crate::value::{FieldValue, MapKey, Scalar, UnknownField};

/// Canonical 32-byte SHA-256 content digest of a `ProtoNode` or leaf.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest(")?;
        for b in &self.0[..6] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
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

/// Compute the canonical SHA-256 tree digest of a `ProtoNode`.
///
/// Rules (SPEC.md §3):
/// - Fields are hashed in ascending protobuf field-number order.
/// - Default-valued scalars are omitted by invariant before hashing.
/// - Message children contribute their 32-byte `Digest` (so `Hot` and `Cold` hash identically).
/// - Map entries are hashed in canonical sorted `MapKey` order.
/// - Unknown fields are hashed in a dedicated domain-separated section.
pub(crate) fn hash_node(
    fields: &BTreeMap<u32, FieldValue>,
    unknown: &[UnknownField],
) -> Digest {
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
    Digest(bytes)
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
            h.update([TAG_MESSAGE_REF]);
            h.update(node_ref.digest().as_bytes());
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
