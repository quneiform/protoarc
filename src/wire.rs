use std::collections::BTreeMap;
use std::sync::Arc;

use thiserror::Error;

use crate::node::{NodeRef, ProtoArc, ProtoNode};
use crate::value::{FieldValue, Scalar, UnknownField, WireType};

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
}

/// Encode a `ProtoArc` into standard protobuf wire bytes (known fields in ascending
/// field-number order, followed by preserved unknown fields).
pub fn to_wire(arc: &ProtoArc) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    encode_node(arc.root(), &mut out)?;
    Ok(out)
}

/// Decode raw protobuf wire bytes without a schema descriptor: every field is captured
/// losslessly as an `UnknownField` in wire order so `to_wire` round-trips byte-for-byte.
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
