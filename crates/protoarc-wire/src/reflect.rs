// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Direct, zero-wire-roundtrip reflection between [`ProtoNode`]/[`ProtoArc`] and
//! `buffa_descriptor::DynamicMessage`.
//!
//! Converts hot [`ProtoNode`] trees directly to and from [`DynamicMessage`] without serializing
//! to intermediate Protobuf wire bytes and re-parsing, with full support for nested messages,
//! real `oneof`s (enforcing at most one active arm per real `oneof` group), repeated fields,
//! inline and `Radix16V1` [`protoarc_tree::MerkleMap`] fields, and preserved unknown fields.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use buffa::encoding::encode_varint;
use buffa::unknown_fields::{UnknownField as BuffaUnknownField, UnknownFieldData};
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, FieldDescriptor, FieldKind, MapKey as BuffaMapKey, MapValue,
    MessageDescriptor, MessageIndex, ReflectMessage, ReflectMessageMut, ScalarType, SingularKind,
    Value as BuffaValue,
};
use bytes::Bytes;
use protoarc_rule::{MapKey, RedactionMode, Scalar, UnknownField, WireType, varint};
use protoarc_tree::{FieldValue, NodeRef, ProtoArc, ProtoNode};

use crate::buffa_backend::{BuffaBackendError, ProtoSchema};

/// Convert a hot [`ProtoNode`] directly into a [`DynamicMessage`] without encoding or decoding
/// intermediate Protobuf wire bytes.
///
/// Validates real `oneof` exclusivity (refusing a synthetic `ProtoNode` that populates more than
/// one arm of the same real `oneof`), recursively populates nested messages, converts both
/// inline `FieldValue::Map` and `FieldValue::MerkleMap` fields, and transfers preserved unknown
/// fields verbatim.
pub fn proto_node_to_dynamic(
    pool: &Arc<DescriptorPool>,
    msg_idx: MessageIndex,
    node: &ProtoNode,
) -> Result<DynamicMessage, BuffaBackendError> {
    let desc = pool.message(msg_idx);
    let mut dm = DynamicMessage::new(Arc::clone(pool), msg_idx);

    // Track real oneof groups to fail closed if two arms of the same real oneof are both present.
    let mut seen_oneofs: HashMap<u16, u32> = HashMap::new();

    for (&fnum, fv) in node.fields() {
        let fd = desc
            .field(fnum)
            .ok_or_else(|| BuffaBackendError::UnknownField {
                message: desc.full_name().to_owned(),
                field_number: fnum,
            })?;
        if let Some(oneof_idx) = fd
            .oneof_index()
            .filter(|&oi| !desc.oneofs()[oi as usize].is_synthetic())
            && let Some(prev) = seen_oneofs.insert(oneof_idx, fnum)
        {
            return Err(BuffaBackendError::TypeMismatch {
                field_number: fnum,
                detail: format!(
                    "real oneof group {oneof_idx} has multiple active fields ({prev} and {fnum})"
                ),
            });
        }
        let bv = proto_value_to_buffa_field(pool, fv, fd)?;
        dm.try_set(fd, bv)?;
    }

    if !node.unknown().is_empty() {
        let raw_unknown = encode_unknown_fields(node.unknown())?;
        dm.merge(&raw_unknown)?;
    }

    Ok(dm)
}

/// Convert a hot [`ProtoArc`] directly into a [`DynamicMessage`] under `schema`.
pub fn proto_arc_to_dynamic(
    schema: &ProtoSchema,
    arc: &ProtoArc,
) -> Result<DynamicMessage, BuffaBackendError> {
    proto_node_to_dynamic(schema.pool(), schema.message_index(), arc.root())
}

/// Convert a [`DynamicMessage`] directly into a [`ProtoNode`] under `mode` without encoding or
/// decoding intermediate Protobuf wire bytes.
///
/// Preserves explicit field presence (including active `oneof` arms set to default values),
/// nested messages, repeated lists, maps, and unknown fields.
pub fn dynamic_to_proto_node(
    msg: &DynamicMessage,
    mode: RedactionMode,
) -> Result<ProtoNode, BuffaBackendError> {
    let desc = msg.message_descriptor();
    let mut fields: BTreeMap<u32, FieldValue> = BTreeMap::new();

    for fd in desc.fields() {
        let fnum = fd.number();
        let Some(val) = msg.field_by_number(fnum) else {
            continue;
        };
        if !msg.has(fd) {
            continue;
        }
        let fv = match val {
            BuffaValue::List(items) => {
                if items.is_empty() {
                    continue;
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(buffa_singular_to_field_value(item, mode)?);
                }
                FieldValue::Repeated(Arc::from(out))
            }
            BuffaValue::Map(entries) => {
                if entries.is_empty() {
                    continue;
                }
                let mut map = BTreeMap::new();
                for (k, v) in entries.iter() {
                    map.insert(
                        buffa_map_key_to_structural(k),
                        buffa_singular_to_field_value(v, mode)?,
                    );
                }
                FieldValue::Map(Arc::new(map))
            }
            other => buffa_singular_to_field_value(other, mode)?,
        };
        fields.insert(fnum, fv);
    }

    let mut unknown = Vec::with_capacity(msg.unknown_fields().len());
    for uf in msg.unknown_fields().iter() {
        unknown.push(buffa_unknown_to_structural(uf)?);
    }

    Ok(ProtoNode::new(mode, fields, unknown))
}

/// Convert a [`DynamicMessage`] directly into a [`ProtoArc`] under `mode`.
pub fn dynamic_to_proto_arc(
    msg: &DynamicMessage,
    mode: RedactionMode,
) -> Result<ProtoArc, BuffaBackendError> {
    Ok(ProtoArc::from_node(Arc::new(dynamic_to_proto_node(
        msg, mode,
    )?)))
}

/// Inspect the active arm of a named real `oneof` directly on a [`ProtoNode`] without copying or
/// decoding.
///
/// Returns `Some((field_number, proto_field_name, value))` for the present arm, or `None` if no
/// arm of `oneof_name` is set (or if `oneof_name` is not a real oneof on `desc`).
pub fn active_oneof_field<'a>(
    desc: &'a MessageDescriptor,
    node: &'a ProtoNode,
    oneof_name: &str,
) -> Option<(u32, &'a str, &'a FieldValue)> {
    let target_idx = desc
        .oneofs()
        .iter()
        .enumerate()
        .find(|(_, o)| !o.is_synthetic() && o.name() == oneof_name)
        .map(|(i, _)| i as u16)?;
    for fd in desc.fields() {
        if fd.oneof_index() == Some(target_idx)
            && let Some(val) = node.get_field(fd.number())
        {
            return Some((fd.number(), fd.name(), val));
        }
    }
    None
}

/// Extension methods for direct zero-wire-roundtrip reflection on [`ProtoNode`] and [`ProtoArc`].
pub trait ProtoNodeReflectExt: Sized {
    /// Convert directly into a [`DynamicMessage`] without intermediate wire encode/decode.
    fn to_dynamic(&self, schema: &ProtoSchema) -> Result<DynamicMessage, BuffaBackendError>;

    /// Construct directly from a [`DynamicMessage`] without intermediate wire encode/decode.
    fn from_dynamic(msg: &DynamicMessage, mode: RedactionMode) -> Result<Self, BuffaBackendError>;
}

impl ProtoNodeReflectExt for ProtoNode {
    fn to_dynamic(&self, schema: &ProtoSchema) -> Result<DynamicMessage, BuffaBackendError> {
        proto_node_to_dynamic(schema.pool(), schema.message_index(), self)
    }

    fn from_dynamic(msg: &DynamicMessage, mode: RedactionMode) -> Result<Self, BuffaBackendError> {
        dynamic_to_proto_node(msg, mode)
    }
}

impl ProtoNodeReflectExt for ProtoArc {
    fn to_dynamic(&self, schema: &ProtoSchema) -> Result<DynamicMessage, BuffaBackendError> {
        proto_arc_to_dynamic(schema, self)
    }

    fn from_dynamic(msg: &DynamicMessage, mode: RedactionMode) -> Result<Self, BuffaBackendError> {
        dynamic_to_proto_arc(msg, mode)
    }
}

// ---------------------------------------------------------------------------
// Internal Converters
// ---------------------------------------------------------------------------

fn proto_map_key_to_buffa(
    key: &MapKey,
    kind: ScalarType,
    field_number: u32,
) -> Result<BuffaMapKey, BuffaBackendError> {
    match (key, kind) {
        (MapKey::Bool(b), ScalarType::Bool) => Ok(BuffaMapKey::Bool(*b)),
        (MapKey::Int(v), ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32) => {
            let i = i32::try_from(*v).map_err(|_| BuffaBackendError::TypeMismatch {
                field_number,
                detail: format!("int32 map key out of range: {v}"),
            })?;
            Ok(BuffaMapKey::I32(i))
        }
        (MapKey::Int(v), ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64) => {
            Ok(BuffaMapKey::I64(*v))
        }
        (MapKey::Uint(v), ScalarType::Uint32 | ScalarType::Fixed32) => {
            let u = u32::try_from(*v).map_err(|_| BuffaBackendError::TypeMismatch {
                field_number,
                detail: format!("uint32 map key out of range: {v}"),
            })?;
            Ok(BuffaMapKey::U32(u))
        }
        (MapKey::Uint(v), ScalarType::Uint64 | ScalarType::Fixed64) => Ok(BuffaMapKey::U64(*v)),
        (MapKey::String(s), ScalarType::String) => Ok(BuffaMapKey::String(s.clone())),
        _ => Err(BuffaBackendError::TypeMismatch {
            field_number,
            detail: format!("incompatible map key {key:?} for kind {kind:?}"),
        }),
    }
}

fn proto_singular_to_buffa(
    pool: &Arc<DescriptorPool>,
    val: &FieldValue,
    kind: SingularKind,
    field_number: u32,
) -> Result<BuffaValue, BuffaBackendError> {
    match (val, kind) {
        (FieldValue::Scalar(Scalar::Bool(b)), SingularKind::Scalar(ScalarType::Bool)) => {
            Ok(BuffaValue::Bool(*b))
        }
        (
            FieldValue::Scalar(Scalar::Int32(v)),
            SingularKind::Scalar(ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32),
        ) => Ok(BuffaValue::I32(*v)),
        (
            FieldValue::Scalar(Scalar::Int64(v)),
            SingularKind::Scalar(ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64),
        ) => Ok(BuffaValue::I64(*v)),
        (
            FieldValue::Scalar(Scalar::Uint32(v)),
            SingularKind::Scalar(ScalarType::Uint32 | ScalarType::Fixed32),
        ) => Ok(BuffaValue::U32(*v)),
        (
            FieldValue::Scalar(Scalar::Uint64(v)),
            SingularKind::Scalar(ScalarType::Uint64 | ScalarType::Fixed64),
        ) => Ok(BuffaValue::U64(*v)),
        (FieldValue::Scalar(Scalar::Float(v)), SingularKind::Scalar(ScalarType::Float)) => {
            Ok(BuffaValue::F32(*v))
        }
        (FieldValue::Scalar(Scalar::Double(v)), SingularKind::Scalar(ScalarType::Double)) => {
            Ok(BuffaValue::F64(*v))
        }
        (FieldValue::Scalar(Scalar::Enum(v)), SingularKind::Enum(_)) => {
            Ok(BuffaValue::EnumNumber(*v))
        }
        (FieldValue::Bytes(b), SingularKind::Scalar(ScalarType::Bytes)) => {
            Ok(BuffaValue::Bytes(b.to_vec()))
        }
        (FieldValue::String(s), SingularKind::Scalar(ScalarType::String)) => {
            Ok(BuffaValue::String(s.as_ref().to_owned()))
        }
        (FieldValue::Message(NodeRef::Hot(child)), SingularKind::Message(sub_idx)) => Ok(
            BuffaValue::Message(proto_node_to_dynamic(pool, sub_idx, child)?),
        ),
        (
            FieldValue::ColdBytes(_)
            | FieldValue::ColdString(_)
            | FieldValue::ColdRepeated(_)
            | FieldValue::Message(NodeRef::Cold(_)),
            _,
        ) => Err(BuffaBackendError::UnsupportedColdRef),
        _ => Err(BuffaBackendError::TypeMismatch {
            field_number,
            detail: format!("cannot convert {val:?} into buffa kind {kind:?}"),
        }),
    }
}

fn proto_value_to_buffa_field(
    pool: &Arc<DescriptorPool>,
    val: &FieldValue,
    fd: &FieldDescriptor,
) -> Result<BuffaValue, BuffaBackendError> {
    match fd.kind() {
        FieldKind::Map {
            key: key_kind,
            value: val_kind,
        } => {
            let owned_entries;
            let entries: &BTreeMap<MapKey, FieldValue> = match val {
                FieldValue::Map(entries) => entries.as_ref(),
                FieldValue::MerkleMap(mm) => {
                    owned_entries = mm
                        .collect_entries_checked()
                        .map_err(|_| BuffaBackendError::UnsupportedColdRef)?;
                    &owned_entries
                }
                _ => {
                    return Err(BuffaBackendError::NotAMap {
                        field_number: fd.number(),
                    });
                }
            };
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries.iter() {
                let bk = proto_map_key_to_buffa(k, key_kind, fd.number())?;
                let bv = proto_singular_to_buffa(pool, v, val_kind, fd.number())?;
                out.push((bk, bv));
            }
            Ok(BuffaValue::Map(MapValue::from_entries(out)))
        }
        FieldKind::List(elem_kind) => {
            let FieldValue::Repeated(items) = val else {
                return Err(BuffaBackendError::NotRepeated {
                    field_number: fd.number(),
                });
            };
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(proto_singular_to_buffa(pool, item, elem_kind, fd.number())?);
            }
            Ok(BuffaValue::List(out))
        }
        FieldKind::Singular(sk) => proto_singular_to_buffa(pool, val, sk, fd.number()),
    }
}

fn buffa_map_key_to_structural(k: &BuffaMapKey) -> MapKey {
    match k {
        BuffaMapKey::Bool(b) => MapKey::Bool(*b),
        BuffaMapKey::I32(v) => MapKey::Int(i64::from(*v)),
        BuffaMapKey::I64(v) => MapKey::Int(*v),
        BuffaMapKey::U32(v) => MapKey::Uint(u64::from(*v)),
        BuffaMapKey::U64(v) => MapKey::Uint(*v),
        BuffaMapKey::String(s) => MapKey::String(s.clone()),
    }
}

fn buffa_singular_to_field_value(
    val: &BuffaValue,
    mode: RedactionMode,
) -> Result<FieldValue, BuffaBackendError> {
    match val {
        BuffaValue::Bool(b) => Ok(FieldValue::Scalar(Scalar::Bool(*b))),
        BuffaValue::I32(v) => Ok(FieldValue::Scalar(Scalar::Int32(*v))),
        BuffaValue::I64(v) => Ok(FieldValue::Scalar(Scalar::Int64(*v))),
        BuffaValue::U32(v) => Ok(FieldValue::Scalar(Scalar::Uint32(*v))),
        BuffaValue::U64(v) => Ok(FieldValue::Scalar(Scalar::Uint64(*v))),
        BuffaValue::F32(v) => Ok(FieldValue::Scalar(Scalar::Float(*v))),
        BuffaValue::F64(v) => Ok(FieldValue::Scalar(Scalar::Double(*v))),
        BuffaValue::EnumNumber(v) => Ok(FieldValue::Scalar(Scalar::Enum(*v))),
        BuffaValue::Bytes(b) => Ok(FieldValue::Bytes(Bytes::copy_from_slice(b))),
        BuffaValue::String(s) => Ok(FieldValue::string(s.as_str())),
        BuffaValue::Message(child) => {
            let node = dynamic_to_proto_node(child, mode)?;
            Ok(FieldValue::Message(NodeRef::Hot(Arc::new(node))))
        }
        BuffaValue::List(_) | BuffaValue::Map(_) => Err(BuffaBackendError::TypeMismatch {
            field_number: 0,
            detail: "nested list/map inside singular value".into(),
        }),
    }
}

fn encode_unknown_fields(unknown: &[UnknownField]) -> Result<Vec<u8>, BuffaBackendError> {
    let mut out = Vec::new();
    for uf in unknown {
        let wt_byte = match uf.wire_type {
            WireType::Varint => {
                let mut cur = uf.raw_bytes.as_slice();
                let _ = varint::read_varint_u64(&mut cur)?;
                0u8
            }
            WireType::Fixed64 => {
                if uf.raw_bytes.len() != 8 {
                    return Err(BuffaBackendError::TypeMismatch {
                        field_number: uf.field_number,
                        detail: "fixed64 unknown field must be 8 bytes".into(),
                    });
                }
                1u8
            }
            WireType::LengthDelimited => 2u8,
            WireType::Fixed32 => {
                if uf.raw_bytes.len() != 4 {
                    return Err(BuffaBackendError::TypeMismatch {
                        field_number: uf.field_number,
                        detail: "fixed32 unknown field must be 4 bytes".into(),
                    });
                }
                5u8
            }
            _ => {
                return Err(BuffaBackendError::TypeMismatch {
                    field_number: uf.field_number,
                    detail: format!("unsupported unknown wire type {:?}", uf.wire_type),
                });
            }
        };
        let tag = (u64::from(uf.field_number) << 3) | u64::from(wt_byte);
        encode_varint(tag, &mut out);
        if uf.wire_type == WireType::LengthDelimited {
            encode_varint(uf.raw_bytes.len() as u64, &mut out);
        }
        out.extend_from_slice(&uf.raw_bytes);
    }
    Ok(out)
}

fn buffa_unknown_to_structural(uf: &BuffaUnknownField) -> Result<UnknownField, BuffaBackendError> {
    match &uf.data {
        UnknownFieldData::Varint(v) => {
            let mut buf = Vec::with_capacity(10);
            encode_varint(*v, &mut buf);
            Ok(UnknownField::new(uf.number, WireType::Varint, buf))
        }
        UnknownFieldData::Fixed64(v) => Ok(UnknownField::new(
            uf.number,
            WireType::Fixed64,
            v.to_le_bytes().to_vec(),
        )),
        UnknownFieldData::Fixed32(v) => Ok(UnknownField::new(
            uf.number,
            WireType::Fixed32,
            v.to_le_bytes().to_vec(),
        )),
        UnknownFieldData::LengthDelimited(b) => Ok(UnknownField::new(
            uf.number,
            WireType::LengthDelimited,
            b.clone(),
        )),
        UnknownFieldData::Group(_) => Err(BuffaBackendError::TypeMismatch {
            field_number: uf.number,
            detail: "proto2 groups are not supported in ProtoNode unknown fields".into(),
        }),
    }
}
