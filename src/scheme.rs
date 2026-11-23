//! Protobuf wire encoding schemes: verification (`check`) and deterministic encoding
//! (`encode` over `DynamicMessage`, `encode_node` over `ProtoNode`).
//!
//! Each scheme implements [`EncodingScheme`] with a stable name and version:
//! - [`ExactScheme`] (`protoarc.encoding.Exact` `1.0.0`): accepts any well-formed protobuf
//!   wire encoding (including unknown fields at message level, rejecting unknown fields inside
//!   map entries) and encodes using the descriptor.
//! - [`CanonicalScheme`] (`protoarc.encoding.Canonical` `1.0.0`): enforces the 8 canonical
//!   encoding rules recursively in a single descriptor-guided pass, rejecting unknown fields
//!   at any depth. Under `Canonical`, implicit-presence `float`/`double` defaults are
//!   all-bits-zero (`+0.0`) only; `-0.0` and distinct NaN bit patterns are written as-is.
//! - [`CosmosAdr027Scheme`] (`protoarc.encoding.CosmosAdr027` `1.0.0`): implements Cosmos
//!   ADR-027 deterministic protobuf serialization (ascending field numbers, minimal varints,
//!   packed repeated scalars, proto3 default omission matching gogoproto, no unknown fields,
//!   opaque `bytes`, and rejecting map fields per ADR-027).
//! - Callers may also implement [`EncodingScheme`] directly for custom schemes.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use buffa::encoding::encode_varint;
use buffa_reflect::{
    DynamicMessage, FieldDescriptor, Kind, MapKey as ReflectMapKey, MessageDescriptor,
    Value as ReflectValue,
};
use thiserror::Error;

use crate::digest::NodeKind;
use crate::node::{NodeRef, ProtoNode};
use crate::value::{FieldValue, MapKey, Scalar, WireType};
use crate::wire::{
    DecodeMode, encode_tag, encode_unknown_fields, field_has_explicit_presence,
    is_canonical_default_value, is_cosmos_default_scalar, validate_message_wire,
    wire_type_for_kind, zigzag32, zigzag64,
};

/// Errors returned by [`EncodingScheme::check`], [`EncodingScheme::encode`], and
/// [`EncodingScheme::encode_node`].
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SchemeError {
    #[error("malformed protobuf wire data: {0}")]
    MalformedWire(String),
    #[error("unknown field {field_number} is not allowed under this encoding scheme")]
    UnknownField { field_number: u32 },
    #[error("non-canonical encoding at byte offset {offset} (rule {rule}): {detail}")]
    NonCanonical {
        offset: usize,
        rule: u8,
        detail: String,
    },
    #[error("invalid UTF-8 in string field")]
    InvalidUtf8,
    #[error("unsupported encoding feature: {0}")]
    Unsupported(String),
}

/// A named, versioned protobuf wire encoding scheme.
///
/// Built-in implementations are [`ExactScheme`], [`CanonicalScheme`], and
/// [`CosmosAdr027Scheme`]. Callers may implement this trait directly to supply custom
/// schemes with their own `name()`, `version()`, `check()`, `encode()`, and `encode_node()`.
pub trait EncodingScheme {
    /// Stable scheme name (e.g. `"protoarc.encoding.Canonical"`).
    fn name(&self) -> &str;

    /// SemVer version of this scheme definition (e.g. `"1.0.0"`).
    fn version(&self) -> &str;

    /// Verify that `bytes` conforms to this scheme for message type `desc`.
    fn check(&self, desc: &MessageDescriptor, bytes: &[u8]) -> Result<(), SchemeError>;

    /// Encode `msg` (of type `desc`) into wire bytes conforming to this scheme.
    fn encode(
        &self,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError>;

    /// Encode a [`ProtoNode`] (of type `desc`) into wire bytes conforming to this scheme.
    fn encode_node(
        &self,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError>;
}

/// Exact wire scheme (`protoarc.encoding.Exact` `1.0.0`).
///
/// Accepts any well-formed protobuf wire encoding (allowing unknown fields, arbitrary field
/// order, non-minimal varints, unpacked repeated scalars, etc.), rejecting truncated data,
/// invalid wire types, zero field numbers, varint overflows, unknown fields inside map
/// entries, and invalid UTF-8 in known `string` fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExactScheme;

impl EncodingScheme for ExactScheme {
    fn name(&self) -> &str {
        "protoarc.encoding.Exact"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn check(&self, desc: &MessageDescriptor, bytes: &[u8]) -> Result<(), SchemeError> {
        validate_message_wire(desc, bytes, DecodeMode::Exact)
    }

    fn encode(
        &self,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        if msg.descriptor() != *desc {
            return Err(SchemeError::Unsupported(format!(
                "message descriptor `{}` does not match target `{}`",
                msg.descriptor().full_name(),
                desc.full_name()
            )));
        }
        Ok(msg.encode_to_vec())
    }

    fn encode_node(
        &self,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        let mut out = Vec::new();
        encode_proto_node(desc, node, EncodeMode::Exact, &mut out)?;
        Ok(out)
    }
}

/// Canonical protobuf encoding scheme (`protoarc.encoding.Canonical` `1.0.0`).
///
/// Implements the 8 canonical encoding rules recursively via `buffa-reflect` descriptors:
/// 1. Ascending field number; singular field appears at most once; unpacked repeated elements
///    are consecutive in list order.
/// 2. Minimal varints for tags, lengths, and varint values (negative `int32`/enum uses
///    10-byte two's complement).
/// 3. Repeated numeric, enum, and bool fields are written packed; empty repeated fields are
///    omitted.
/// 4. Presence is read from the descriptor (explicit presence written when set even at
///    default; implicit presence written only when non-default, with all-bits-zero `+0.0` as
///    the only float/double default so `-0.0` and NaN bit patterns are written as-is; empty
///    set sub-message written as tag + 0 length).
/// 5. Maps are sorted by key (signed/unsigned integers numerically, strings bytewise UTF-8,
///    `false < true`), keys are unique, and each entry writes key (field 1) then value
///    (field 2), both always present.
/// 6. At most one `oneof` member appears on the wire.
/// 7. `string` fields are valid UTF-8.
/// 8. `bytes` fields (including `google.protobuf.Any.value`) are written verbatim without
///    decoding or canonicalizing their contents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanonicalScheme;

impl EncodingScheme for CanonicalScheme {
    fn name(&self) -> &str {
        "protoarc.encoding.Canonical"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn check(&self, desc: &MessageDescriptor, bytes: &[u8]) -> Result<(), SchemeError> {
        validate_message_wire(desc, bytes, DecodeMode::Canonical)
    }

    fn encode(
        &self,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        encode_dynamic_deterministic(desc, msg, EncodeMode::Canonical)
    }

    fn encode_node(
        &self,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        let mut out = Vec::new();
        encode_proto_node(desc, node, EncodeMode::Canonical, &mut out)?;
        Ok(out)
    }
}

/// Cosmos ADR-027 deterministic protobuf encoding scheme
/// (`protoarc.encoding.CosmosAdr027` `1.0.0`).
///
/// Enforces ascending field numbers, minimal varints, packed repeated scalars, proto3 default
/// omission for implicit-presence fields (including `-0.0` matching gogoproto), no unknown
/// fields at any depth, valid UTF-8 strings, opaque `bytes`, and rejects map fields per
/// ADR-027.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CosmosAdr027Scheme;

impl EncodingScheme for CosmosAdr027Scheme {
    fn name(&self) -> &str {
        "protoarc.encoding.CosmosAdr027"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn check(&self, desc: &MessageDescriptor, bytes: &[u8]) -> Result<(), SchemeError> {
        validate_message_wire(desc, bytes, DecodeMode::CosmosAdr027)
    }

    fn encode(
        &self,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        encode_dynamic_deterministic(desc, msg, EncodeMode::CosmosAdr027)
    }

    fn encode_node(
        &self,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        let mut out = Vec::new();
        encode_proto_node(desc, node, EncodeMode::CosmosAdr027, &mut out)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncodeMode {
    Exact,
    Canonical,
    CosmosAdr027,
}

fn wire_type_checked(kind: &Kind) -> Result<WireType, SchemeError> {
    wire_type_for_kind(kind).map_err(|e| SchemeError::Unsupported(e.to_string()))
}

// ── DynamicMessage deterministic encoder ────────────────────────────────────

fn encode_dynamic_deterministic(
    desc: &MessageDescriptor,
    msg: &DynamicMessage,
    mode: EncodeMode,
) -> Result<Vec<u8>, SchemeError> {
    if msg.descriptor() != *desc {
        return Err(SchemeError::Unsupported(format!(
            "message descriptor `{}` does not match target `{}`",
            msg.descriptor().full_name(),
            desc.full_name()
        )));
    }
    let mut out = Vec::new();
    encode_dynamic_message(msg, mode, &mut out)?;
    Ok(out)
}

fn encode_dynamic_message(
    msg: &DynamicMessage,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if let Some(field_number) = msg.unknown_fields().map(|(n, _)| n).min() {
        return Err(SchemeError::UnknownField { field_number });
    }

    // Collect populated fields sorted by ascending field number (Rule 1).
    let mut sorted: BTreeMap<u32, (FieldDescriptor, &ReflectValue)> = BTreeMap::new();
    for (fd, val) in msg.fields() {
        sorted.insert(fd.number(), (fd, val));
    }

    let mut seen_oneofs: BTreeSet<String> = BTreeSet::new();
    for (_num, (fd, val)) in sorted {
        if let Some(oneof) = fd.containing_oneof()
            && !oneof.is_synthetic()
            && !seen_oneofs.insert(oneof.name().to_owned())
        {
            return Err(SchemeError::NonCanonical {
                offset: out.len(),
                rule: 6,
                detail: format!("multiple members set for oneof `{}`", oneof.name()),
            });
        }
        encode_dynamic_field(&fd, val, mode, out)?;
    }
    Ok(())
}

fn reflect_is_default(val: &ReflectValue, mode: EncodeMode) -> bool {
    match val {
        ReflectValue::Bool(v) => !*v,
        ReflectValue::I32(v) => *v == 0,
        ReflectValue::I64(v) => *v == 0,
        ReflectValue::U32(v) => *v == 0,
        ReflectValue::U64(v) => *v == 0,
        ReflectValue::EnumNumber(v) => *v == 0,
        ReflectValue::F32(v) => match mode {
            EncodeMode::CosmosAdr027 => *v == 0.0,
            EncodeMode::Canonical | EncodeMode::Exact => v.to_bits() == 0,
        },
        ReflectValue::F64(v) => match mode {
            EncodeMode::CosmosAdr027 => *v == 0.0,
            EncodeMode::Canonical | EncodeMode::Exact => v.to_bits() == 0,
        },
        ReflectValue::String(s) => s.is_empty(),
        ReflectValue::Bytes(b) => b.is_empty(),
        ReflectValue::List(items) => items.is_empty(),
        ReflectValue::Map(entries) => entries.is_empty(),
        ReflectValue::Message(_) => false,
    }
}

fn encode_dynamic_field(
    field: &FieldDescriptor,
    val: &ReflectValue,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if field.is_map() {
        if mode == EncodeMode::CosmosAdr027 {
            return Err(SchemeError::Unsupported(
                "Cosmos ADR-027 rejects map fields".into(),
            ));
        }
        let ReflectValue::Map(entries) = val else {
            return Err(SchemeError::MalformedWire(format!(
                "expected map value for field {}",
                field.number()
            )));
        };
        return encode_dynamic_map(field, entries, mode, out);
    }

    if field.is_list() {
        let ReflectValue::List(items) = val else {
            return Err(SchemeError::MalformedWire(format!(
                "expected list value for field {}",
                field.number()
            )));
        };
        return encode_dynamic_list(field, items, mode, out);
    }

    let kind = field.kind();
    if !field_has_explicit_presence(field) && reflect_is_default(val, mode) {
        return Ok(());
    }

    encode_dynamic_singular(field.number(), &kind, val, mode, out)
}

fn encode_dynamic_list(
    field: &FieldDescriptor,
    items: &[ReflectValue],
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if items.is_empty() {
        return Ok(());
    }
    let kind = field.kind();
    if field.is_packable() {
        let mut packed = Vec::new();
        for item in items {
            write_reflect_scalar(&kind, item, &mut packed)?;
        }
        encode_tag(field.number(), WireType::LengthDelimited, out);
        encode_varint(packed.len() as u64, out);
        out.extend_from_slice(&packed);
    } else {
        for item in items {
            encode_dynamic_singular(field.number(), &kind, item, mode, out)?;
        }
    }
    Ok(())
}

fn encode_dynamic_map(
    field: &FieldDescriptor,
    entries: &HashMap<ReflectMapKey, ReflectValue>,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if entries.is_empty() {
        return Ok(());
    }
    let Kind::Message(entry_desc) = field.kind() else {
        return Err(SchemeError::MalformedWire(format!(
            "map field {} does not have a message descriptor",
            field.number()
        )));
    };
    let key_field = entry_desc
        .get_field_by_number(1)
        .ok_or_else(|| SchemeError::MalformedWire("map entry missing key field 1".into()))?;
    let val_field = entry_desc
        .get_field_by_number(2)
        .ok_or_else(|| SchemeError::MalformedWire("map entry missing value field 2".into()))?;
    let key_kind = key_field.kind();
    let val_kind = val_field.kind();

    let mut sorted_entries: Vec<(&ReflectMapKey, &ReflectValue)> = entries.iter().collect();
    sorted_entries.sort_by_key(|(a, _)| *a);

    for (k, v) in sorted_entries {
        let mut entry_buf = Vec::new();
        let key_val = reflect_map_key_to_value(k);
        // Canonical Rule 5: key (1) then value (2), both always present.
        encode_dynamic_singular(1, &key_kind, &key_val, mode, &mut entry_buf)?;
        encode_dynamic_singular(2, &val_kind, v, mode, &mut entry_buf)?;
        encode_tag(field.number(), WireType::LengthDelimited, out);
        encode_varint(entry_buf.len() as u64, out);
        out.extend_from_slice(&entry_buf);
    }
    Ok(())
}

fn encode_dynamic_singular(
    field_number: u32,
    kind: &Kind,
    val: &ReflectValue,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    match (kind, val) {
        (Kind::Message(_), ReflectValue::Message(sub)) => {
            let mut sub_buf = Vec::new();
            encode_dynamic_message(sub, mode, &mut sub_buf)?;
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(sub_buf.len() as u64, out);
            out.extend_from_slice(&sub_buf);
            Ok(())
        }
        (Kind::String, ReflectValue::String(s)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        (Kind::Bytes, ReflectValue::Bytes(b)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b.as_ref());
            Ok(())
        }
        _ => {
            encode_tag(field_number, wire_type_checked(kind)?, out);
            write_reflect_scalar(kind, val, out)
        }
    }
}

fn write_reflect_scalar(
    kind: &Kind,
    val: &ReflectValue,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    let scalar = match val {
        ReflectValue::Bool(v) => Scalar::Bool(*v),
        ReflectValue::I32(v) => Scalar::Int32(*v),
        ReflectValue::I64(v) => Scalar::Int64(*v),
        ReflectValue::U32(v) => Scalar::Uint32(*v),
        ReflectValue::U64(v) => Scalar::Uint64(*v),
        ReflectValue::F32(v) => Scalar::Float(*v),
        ReflectValue::F64(v) => Scalar::Double(*v),
        ReflectValue::EnumNumber(v) => Scalar::Enum(*v),
        _ => {
            return Err(SchemeError::MalformedWire(format!(
                "value {val:?} does not match scalar field kind {kind:?}"
            )));
        }
    };
    write_scalar_payload(kind, scalar, out)
}

fn reflect_map_key_to_value(key: &ReflectMapKey) -> ReflectValue {
    match key {
        ReflectMapKey::Bool(b) => ReflectValue::Bool(*b),
        ReflectMapKey::I32(v) => ReflectValue::I32(*v),
        ReflectMapKey::I64(v) => ReflectValue::I64(*v),
        ReflectMapKey::U32(v) => ReflectValue::U32(*v),
        ReflectMapKey::U64(v) => ReflectValue::U64(*v),
        ReflectMapKey::String(s) => ReflectValue::String(s.clone()),
    }
}

// ── ProtoNode descriptor-guided encoder ─────────────────────────────────────

fn encode_proto_node(
    desc: &MessageDescriptor,
    node: &ProtoNode,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if node.kind() != NodeKind::Message {
        return Err(SchemeError::Unsupported(
            "cannot wire-encode an internal Merkle bucket node".into(),
        ));
    }

    if mode != EncodeMode::Exact
        && let Some(u) = node.unknown().first()
    {
        return Err(SchemeError::UnknownField {
            field_number: u.field_number,
        });
    }

    let mut seen_oneofs: BTreeSet<String> = BTreeSet::new();
    for (&field_number, value) in node.fields() {
        let Some(field) = desc.get_field_by_number(field_number) else {
            return Err(SchemeError::UnknownField { field_number });
        };

        if mode != EncodeMode::Exact
            && let Some(oneof) = field.containing_oneof()
            && !oneof.is_synthetic()
            && !seen_oneofs.insert(oneof.name().to_owned())
        {
            return Err(SchemeError::NonCanonical {
                offset: out.len(),
                rule: 6,
                detail: format!("multiple members set for oneof `{}`", oneof.name()),
            });
        }

        encode_proto_field(&field, value, mode, out)?;
    }

    if mode == EncodeMode::Exact {
        encode_unknown_fields(node.unknown(), out);
    }

    Ok(())
}

fn encode_proto_field(
    field: &FieldDescriptor,
    value: &FieldValue,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if field.is_map() {
        if mode == EncodeMode::CosmosAdr027 {
            return Err(SchemeError::Unsupported(
                "Cosmos ADR-027 rejects map fields".into(),
            ));
        }
        let FieldValue::Map(entries) = value else {
            return Err(SchemeError::MalformedWire(format!(
                "expected map value for field {}",
                field.number()
            )));
        };
        if entries.is_empty() {
            return Ok(());
        }
        let Kind::Message(entry_desc) = field.kind() else {
            return Err(SchemeError::MalformedWire(format!(
                "map field {} lacks entry descriptor",
                field.number()
            )));
        };
        let key_field = entry_desc
            .get_field_by_number(1)
            .ok_or_else(|| SchemeError::MalformedWire("map entry missing key field 1".into()))?;
        let val_field = entry_desc
            .get_field_by_number(2)
            .ok_or_else(|| SchemeError::MalformedWire("map entry missing value field 2".into()))?;
        let key_kind = key_field.kind();
        let val_kind = val_field.kind();

        for (k, v) in entries.iter() {
            let mut entry_buf = Vec::new();
            let key_fv = map_key_to_field_value(k, &key_kind)?;
            encode_proto_singular(1, &key_kind, &key_fv, mode, &mut entry_buf)?;
            encode_proto_singular(2, &val_kind, v, mode, &mut entry_buf)?;
            encode_tag(field.number(), WireType::LengthDelimited, out);
            encode_varint(entry_buf.len() as u64, out);
            out.extend_from_slice(&entry_buf);
        }
        return Ok(());
    }

    if field.is_list() {
        let FieldValue::Repeated(items) = value else {
            return Err(SchemeError::MalformedWire(format!(
                "expected repeated value for field {}",
                field.number()
            )));
        };
        if items.is_empty() {
            return Ok(());
        }
        let kind = field.kind();
        if field.is_packable() {
            let mut packed = Vec::new();
            for item in items.iter() {
                let FieldValue::Scalar(s) = item else {
                    return Err(SchemeError::MalformedWire(format!(
                        "expected scalar element in packed field {}",
                        field.number()
                    )));
                };
                write_scalar_payload(&kind, *s, &mut packed)?;
            }
            encode_tag(field.number(), WireType::LengthDelimited, out);
            encode_varint(packed.len() as u64, out);
            out.extend_from_slice(&packed);
        } else {
            for item in items.iter() {
                encode_proto_singular(field.number(), &kind, item, mode, out)?;
            }
        }
        return Ok(());
    }

    let kind = field.kind();
    if !field_has_explicit_presence(field) {
        let is_default = match mode {
            EncodeMode::CosmosAdr027 => match value {
                FieldValue::Scalar(s) => is_cosmos_default_scalar(s),
                other => is_canonical_default_value(other),
            },
            EncodeMode::Canonical | EncodeMode::Exact => is_canonical_default_value(value),
        };
        if is_default {
            return Ok(());
        }
    }

    encode_proto_singular(field.number(), &kind, value, mode, out)
}

fn encode_proto_singular(
    field_number: u32,
    kind: &Kind,
    value: &FieldValue,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    match (kind, value) {
        (Kind::Message(sub_desc), FieldValue::Message(NodeRef::Hot(child))) => {
            let mut sub_buf = Vec::new();
            encode_proto_node(sub_desc, child, mode, &mut sub_buf)?;
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(sub_buf.len() as u64, out);
            out.extend_from_slice(&sub_buf);
            Ok(())
        }
        (Kind::Message(_), FieldValue::Message(NodeRef::Cold(_))) => Err(SchemeError::Unsupported(
            "cannot encode cold node without hydration".into(),
        )),
        (Kind::String, FieldValue::String(s)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        (Kind::Bytes, FieldValue::Bytes(b)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b);
            Ok(())
        }
        (_, FieldValue::Scalar(s)) => {
            encode_tag(field_number, wire_type_checked(kind)?, out);
            write_scalar_payload(kind, *s, out)
        }
        _ => Err(SchemeError::MalformedWire(format!(
            "value {value:?} does not match field {field_number} kind {kind:?}"
        ))),
    }
}

fn map_key_to_field_value(key: &MapKey, kind: &Kind) -> Result<FieldValue, SchemeError> {
    match (kind, key) {
        (Kind::Bool, MapKey::Bool(b)) => Ok(FieldValue::Scalar(Scalar::Bool(*b))),
        (Kind::Int32 | Kind::Sint32 | Kind::Sfixed32, MapKey::Int(i)) => {
            let v = i32::try_from(*i).map_err(|_| {
                SchemeError::MalformedWire(format!("i32 map key out of range: {i}"))
            })?;
            Ok(FieldValue::Scalar(Scalar::Int32(v)))
        }
        (Kind::Int64 | Kind::Sint64 | Kind::Sfixed64, MapKey::Int(i)) => {
            Ok(FieldValue::Scalar(Scalar::Int64(*i)))
        }
        (Kind::Uint32 | Kind::Fixed32, MapKey::Uint(u)) => {
            let v = u32::try_from(*u).map_err(|_| {
                SchemeError::MalformedWire(format!("u32 map key out of range: {u}"))
            })?;
            Ok(FieldValue::Scalar(Scalar::Uint32(v)))
        }
        (Kind::Uint64 | Kind::Fixed64, MapKey::Uint(u)) => {
            Ok(FieldValue::Scalar(Scalar::Uint64(*u)))
        }
        (Kind::String, MapKey::String(s)) => Ok(FieldValue::string(s)),
        _ => Err(SchemeError::MalformedWire(format!(
            "map key {key:?} does not match key kind {kind:?}"
        ))),
    }
}

fn write_scalar_payload(kind: &Kind, scalar: Scalar, out: &mut Vec<u8>) -> Result<(), SchemeError> {
    match (kind, scalar) {
        (Kind::Bool, Scalar::Bool(b)) => encode_varint(u64::from(b), out),
        // Rule 2: negative int32/enum uses 10-byte two's complement (`i32 as i64 as u64`).
        (Kind::Int32, Scalar::Int32(v)) => encode_varint(v as i64 as u64, out),
        (Kind::Int64, Scalar::Int64(v)) => encode_varint(v as u64, out),
        (Kind::Uint32, Scalar::Uint32(v)) => encode_varint(u64::from(v), out),
        (Kind::Uint64, Scalar::Uint64(v)) => encode_varint(v, out),
        (Kind::Sint32, Scalar::Int32(v)) => encode_varint(u64::from(zigzag32(v)), out),
        (Kind::Sint64, Scalar::Int64(v)) => encode_varint(zigzag64(v), out),
        (Kind::Enum(_), Scalar::Enum(v)) => encode_varint(v as i64 as u64, out),
        (Kind::Fixed64, Scalar::Uint64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Kind::Sfixed64, Scalar::Int64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Kind::Double, Scalar::Double(v)) => out.extend_from_slice(&v.to_bits().to_le_bytes()),
        (Kind::Fixed32, Scalar::Uint32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Kind::Sfixed32, Scalar::Int32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Kind::Float, Scalar::Float(v)) => out.extend_from_slice(&v.to_bits().to_le_bytes()),
        _ => {
            return Err(SchemeError::MalformedWire(format!(
                "scalar {scalar:?} does not match field kind {kind:?}"
            )));
        }
    }
    Ok(())
}
