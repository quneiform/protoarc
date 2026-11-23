use std::collections::BTreeMap;
use std::sync::Arc;

use buffa::unknown_fields::UnknownFieldData;
use buffa_reflect::{DynamicMessage, MapKey as ReflectMapKey, MessageDescriptor, Value as ReflectValue};
use thiserror::Error;

use crate::node::{NodeRef, ProtoArc, ProtoNode};
use crate::scheme::{EncodingScheme, SchemeError};
use crate::value::{FieldValue, MapKey, Scalar, UnknownField, WireType};

/// Errors during protobuf wire decoding/encoding.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("unexpected end of input")]
    UnexpectedEof,
    #[error("varint overflow")]
    VarintOverflow,
    #[error("invalid field number 0")]
    ZeroFieldNumber,
    #[error("unsupported wire type {0}")]
    UnsupportedWireType(u8),
    #[error("cannot encode cold node without hydration")]
    ColdNodeCannotEncode,
    #[error("protobuf decode error: {0}")]
    BuffaDecode(#[from] buffa::DecodeError),
    #[error("encoding scheme check failed: {0}")]
    Scheme(#[from] SchemeError),
}

/// Descriptor-guided protobuf wire decoding via `buffa-reflect`.
///
/// Decodes `bytes` against `desc` into structured `ProtoNode`s (known fields keyed by
/// ascending field number, maps sorted by `MapKey`, unknown fields preserved). Because
/// known fields are placed into canonical `BTreeMap` slots, two wire-reordered encodings
/// of the same message decode to identical `ProtoNode`s and identical [`crate::TreeHash`]es.
pub fn from_wire(desc: &MessageDescriptor, bytes: &[u8]) -> Result<ProtoArc, WireError> {
    let msg = DynamicMessage::decode(desc.clone(), bytes)?;
    let node = dynamic_to_node(&msg)?;
    Ok(ProtoArc::from_node(Arc::new(node)))
}

/// Verify `bytes` against `scheme` for `desc`, then decode into a [`ProtoArc`] via
/// [`from_wire`].
pub fn from_wire_with_scheme(
    scheme: &dyn EncodingScheme,
    desc: &MessageDescriptor,
    bytes: &[u8],
) -> Result<ProtoArc, WireError> {
    scheme.check(desc, bytes)?;
    from_wire(desc, bytes)
}

fn dynamic_to_node(msg: &DynamicMessage) -> Result<ProtoNode, WireError> {
    let mut fields = BTreeMap::new();
    for (fd, val) in msg.fields() {
        fields.insert(fd.number(), dynamic_value_to_field_value(val)?);
    }

    let mut unknown = Vec::new();
    for (_field_num, set) in msg.unknown_fields() {
        for u in set.iter() {
            let (wire_type, raw_bytes): (WireType, Arc<[u8]>) = match &u.data {
                UnknownFieldData::Varint(v) => {
                    let mut buf = Vec::with_capacity(10);
                    encode_varint(*v, &mut buf);
                    (WireType::Varint, Arc::from(buf))
                }
                UnknownFieldData::Fixed64(v) => {
                    (WireType::Fixed64, Arc::from(v.to_le_bytes().as_slice()))
                }
                UnknownFieldData::Fixed32(v) => {
                    (WireType::Fixed32, Arc::from(v.to_le_bytes().as_slice()))
                }
                UnknownFieldData::LengthDelimited(data) => {
                    (WireType::LengthDelimited, Arc::from(data.as_slice()))
                }
                UnknownFieldData::Group(_) => return Err(WireError::UnsupportedWireType(3)),
            };
            unknown.push(UnknownField {
                field_number: u.number,
                wire_type,
                raw_bytes,
            });
        }
    }

    Ok(ProtoNode::new(fields, unknown))
}

fn dynamic_value_to_field_value(val: &ReflectValue) -> Result<FieldValue, WireError> {
    match val {
        ReflectValue::Bool(v) => Ok(FieldValue::Scalar(Scalar::Bool(*v))),
        ReflectValue::I32(v) => Ok(FieldValue::Scalar(Scalar::Int32(*v))),
        ReflectValue::I64(v) => Ok(FieldValue::Scalar(Scalar::Int64(*v))),
        ReflectValue::U32(v) => Ok(FieldValue::Scalar(Scalar::Uint32(*v))),
        ReflectValue::U64(v) => Ok(FieldValue::Scalar(Scalar::Uint64(*v))),
        ReflectValue::F32(v) => Ok(FieldValue::Scalar(Scalar::Float(*v))),
        ReflectValue::F64(v) => Ok(FieldValue::Scalar(Scalar::Double(*v))),
        ReflectValue::EnumNumber(v) => Ok(FieldValue::Scalar(Scalar::Enum(*v))),
        ReflectValue::String(s) => Ok(FieldValue::string(s.as_str())),
        ReflectValue::Bytes(b) => Ok(FieldValue::bytes(b.as_ref())),
        ReflectValue::Message(sub) => {
            let child = dynamic_to_node(sub)?;
            Ok(FieldValue::Message(NodeRef::hot(child)))
        }
        ReflectValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(dynamic_value_to_field_value(item)?);
            }
            Ok(FieldValue::repeated(out))
        }
        ReflectValue::Map(entries) => {
            let mut out = BTreeMap::new();
            for (k, v) in entries {
                let key = match k {
                    ReflectMapKey::Bool(b) => MapKey::Bool(*b),
                    ReflectMapKey::I32(i) => MapKey::Int(i64::from(*i)),
                    ReflectMapKey::I64(i) => MapKey::Int(*i),
                    ReflectMapKey::U32(u) => MapKey::Uint(u64::from(*u)),
                    ReflectMapKey::U64(u) => MapKey::Uint(*u),
                    ReflectMapKey::String(s) => MapKey::String(s.clone()),
                };
                out.insert(key, dynamic_value_to_field_value(v)?);
            }
            Ok(FieldValue::Map(out))
        }
    }
}

/// Encode a `ProtoArc` into standard protobuf wire bytes (known fields in ascending
/// field-number order, followed by preserved unknown fields).
pub fn to_wire(arc: &ProtoArc) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    encode_node(arc.root(), &mut out)?;
    Ok(out)
}

/// Decode raw protobuf wire bytes **without** a schema descriptor: every field is captured
/// losslessly as an `UnknownField` in wire order so `to_wire` round-trips byte-for-byte.
///
/// **Note**: Because no schema descriptor is consulted, `from_wire_raw` does **not**
/// canonicalize wire field ordering; two wire-reordered encodings of the same message will
/// produce different [`crate::TreeHash`]es under `from_wire_raw`. Use [`from_wire`] (or
/// [`ProtoArc::from_wire`]) for canonical descriptor-guided decoding.
pub fn from_wire_raw(mut input: &[u8]) -> Result<ProtoArc, WireError> {
    let mut unknown = Vec::new();
    while !input.is_empty() {
        let tag = decode_varint(&mut input)?;
        let field_number = u32::try_from(tag >> 3).map_err(|_| WireError::VarintOverflow)?;
        if field_number == 0 {
            return Err(WireError::ZeroFieldNumber);
        }
        let wire_type_raw = (tag & 0x07) as u8;
        let wire_type = WireType::from_u8(wire_type_raw)
            .ok_or(WireError::UnsupportedWireType(wire_type_raw))?;
        let raw_bytes: Arc<[u8]> = match wire_type {
            WireType::Varint => {
                let start = input;
                let _ = decode_varint(&mut input)?;
                let consumed = start.len() - input.len();
                Arc::from(&start[..consumed])
            }
            WireType::Fixed64 => {
                if input.len() < 8 {
                    return Err(WireError::UnexpectedEof);
                }
                let (head, rest) = input.split_at(8);
                input = rest;
                Arc::from(head)
            }
            WireType::Fixed32 => {
                if input.len() < 4 {
                    return Err(WireError::UnexpectedEof);
                }
                let (head, rest) = input.split_at(4);
                input = rest;
                Arc::from(head)
            }
            WireType::LengthDelimited => {
                let len =
                    usize::try_from(decode_varint(&mut input)?).map_err(|_| WireError::VarintOverflow)?;
                if input.len() < len {
                    return Err(WireError::UnexpectedEof);
                }
                let (head, rest) = input.split_at(len);
                input = rest;
                Arc::from(head)
            }
        };
        unknown.push(UnknownField {
            field_number,
            wire_type,
            raw_bytes,
        });
    }
    Ok(ProtoArc::new(BTreeMap::new(), unknown))
}

fn encode_node(node: &ProtoNode, out: &mut Vec<u8>) -> Result<(), WireError> {
    for (&field_number, value) in node.fields() {
        encode_field(field_number, value, out)?;
    }
    for u in node.unknown() {
        encode_tag(u.field_number, u.wire_type, out);
        if u.wire_type == WireType::LengthDelimited {
            encode_varint(u.raw_bytes.len() as u64, out);
        }
        out.extend_from_slice(&u.raw_bytes);
    }
    Ok(())
}

fn encode_field(field_number: u32, value: &FieldValue, out: &mut Vec<u8>) -> Result<(), WireError> {
    match value {
        FieldValue::Scalar(s) => encode_scalar(field_number, *s, out),
        FieldValue::Bytes(b) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b);
        }
        #[cfg(feature = "mmap")]
        FieldValue::FrozenBytes(leaf) => {
            let b = leaf.as_bytes();
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b);
        }
        FieldValue::String(s) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            let b = s.as_bytes();
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b);
        }
        FieldValue::Message(NodeRef::Hot(child)) => {
            let mut buf = Vec::new();
            encode_node(child, &mut buf)?;
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(buf.len() as u64, out);
            out.extend_from_slice(&buf);
        }
        FieldValue::Message(NodeRef::Cold(_)) => return Err(WireError::ColdNodeCannotEncode),
        FieldValue::Repeated(items) => {
            for item in items.iter() {
                encode_field(field_number, item, out)?;
            }
        }
        FieldValue::Map(entries) => {
            for (k, v) in entries {
                let mut entry = Vec::new();
                match k {
                    crate::value::MapKey::Bool(b) => encode_scalar(1, Scalar::Bool(*b), &mut entry),
                    crate::value::MapKey::Int(i) => encode_scalar(1, Scalar::Int64(*i), &mut entry),
                    crate::value::MapKey::Uint(u) => {
                        encode_scalar(1, Scalar::Uint64(*u), &mut entry)
                    }
                    crate::value::MapKey::String(s) => {
                        encode_tag(1, WireType::LengthDelimited, &mut entry);
                        encode_varint(s.len() as u64, &mut entry);
                        entry.extend_from_slice(s.as_bytes());
                    }
                }
                encode_field(2, v, &mut entry)?;
                encode_tag(field_number, WireType::LengthDelimited, out);
                encode_varint(entry.len() as u64, out);
                out.extend_from_slice(&entry);
            }
        }
    }
    Ok(())
}

fn encode_scalar(field_number: u32, s: Scalar, out: &mut Vec<u8>) {
    match s {
        Scalar::Bool(v) => {
            encode_tag(field_number, WireType::Varint, out);
            encode_varint(u64::from(v), out);
        }
        Scalar::Int32(v) => {
            encode_tag(field_number, WireType::Varint, out);
            encode_varint(v as i64 as u64, out);
        }
        Scalar::Int64(v) => {
            encode_tag(field_number, WireType::Varint, out);
            encode_varint(v as u64, out);
        }
        Scalar::Uint32(v) => {
            encode_tag(field_number, WireType::Varint, out);
            encode_varint(u64::from(v), out);
        }
        Scalar::Uint64(v) => {
            encode_tag(field_number, WireType::Varint, out);
            encode_varint(v, out);
        }
        Scalar::Float(v) => {
            encode_tag(field_number, WireType::Fixed32, out);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Scalar::Double(v) => {
            encode_tag(field_number, WireType::Fixed64, out);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Scalar::Enum(v) => {
            encode_tag(field_number, WireType::Varint, out);
            encode_varint(v as i64 as u64, out);
        }
    }
}

fn encode_tag(field_number: u32, wire_type: WireType, out: &mut Vec<u8>) {
    encode_varint((u64::from(field_number) << 3) | u64::from(wire_type as u8), out);
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn decode_varint(input: &mut &[u8]) -> Result<u64, WireError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let (&b, rest) = input.split_first().ok_or(WireError::UnexpectedEof)?;
        *input = rest;
        if shift >= 64 {
            return Err(WireError::VarintOverflow);
        }
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}
