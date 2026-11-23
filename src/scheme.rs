//! Protobuf wire encoding schemes: verification (`check`) and deterministic encoding (`encode`).
//!
//! Each scheme implements [`EncodingScheme`] with a stable name and version:
//! - [`ExactScheme`] (`protoarc.encoding.Exact` `1.0.0`): accepts any well-formed protobuf
//!   wire encoding (including unknown fields) and encodes via `buffa`'s standard wire encoder.
//! - [`CanonicalScheme`] (`protoarc.encoding.Canonical` `1.0.0`): enforces the 8 canonical
//!   encoding rules recursively via `buffa-reflect` descriptors, rejecting unknown fields at
//!   any depth and verifying the fixed point `encode(decode(bytes)) == bytes`.
//! - [`CosmosAdr027Scheme`] (`protoarc.encoding.CosmosAdr027` `1.0.0`): implements Cosmos
//!   ADR-027 deterministic protobuf serialization (ascending field numbers, minimal varints,
//!   packed repeated scalars, proto3 default omission for implicit presence and map entries,
//!   sorted maps, no unknown fields, opaque `bytes`).
//! - Callers may also implement [`EncodingScheme`] directly for custom schemes.

use std::collections::{BTreeMap, HashMap, HashSet};

use buffa::DecodeError;
use buffa::encoding::{Tag, WireType as BuffaWireType, encode_varint};
use buffa_descriptor::generated::descriptor::feature_set::FieldPresence;
use buffa_reflect::{
    DynamicMessage, FieldDescriptor, Kind, MapKey as ReflectMapKey, MessageDescriptor,
    Value as ReflectValue,
};
use thiserror::Error;

/// Errors returned by [`EncodingScheme::check`] and [`EncodingScheme::encode`].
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
/// schemes with their own `name()`, `version()`, `check()`, and `encode()`.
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
}

/// Exact wire scheme (`protoarc.encoding.Exact` `1.0.0`).
///
/// Accepts any well-formed protobuf wire encoding (allowing unknown fields, arbitrary field
/// order, non-minimal varints, unpacked repeated scalars, etc.), rejecting truncated data,
/// invalid wire types, zero field numbers, varint overflows, and invalid UTF-8 in known
/// `string` fields.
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
        validate_raw_wire(bytes)?;
        let _ = DynamicMessage::decode(desc.clone(), bytes).map_err(map_decode_error)?;
        Ok(())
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
///    default; implicit presence written only when non-default; empty set sub-message written
///    as tag + 0 length).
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
        check_deterministic(desc, bytes, DeterministicMode::Canonical)
    }

    fn encode(
        &self,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        encode_deterministic(desc, msg, DeterministicMode::Canonical)
    }
}

/// Cosmos ADR-027 deterministic protobuf encoding scheme
/// (`protoarc.encoding.CosmosAdr027` `1.0.0`).
///
/// Enforces ascending field numbers, minimal varints, packed repeated scalars, proto3 default
/// omission for implicit-presence fields (and for default key/value fields inside map
/// entries), sorted maps, no unknown fields at any depth, valid UTF-8 strings, and opaque
/// `bytes`.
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
        check_deterministic(desc, bytes, DeterministicMode::CosmosAdr027)
    }

    fn encode(
        &self,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        encode_deterministic(desc, msg, DeterministicMode::CosmosAdr027)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeterministicMode {
    /// `protoarc.encoding.Canonical`: map entries always emit both key (1) and value (2).
    Canonical,
    /// `protoarc.encoding.CosmosAdr027`: map entries follow proto3 default omission for key/value.
    CosmosAdr027,
}

fn map_decode_error(err: DecodeError) -> SchemeError {
    match err {
        DecodeError::InvalidUtf8 => SchemeError::InvalidUtf8,
        other => SchemeError::MalformedWire(other.to_string()),
    }
}

/// Validate raw protobuf wire framing at the top level (rejects truncated data, varint
/// overflow, zero/out-of-range field numbers, and invalid/unsupported wire types).
fn validate_raw_wire(mut input: &[u8]) -> Result<(), SchemeError> {
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        let field_number = tag >> 3;
        if field_number == 0 || field_number > 0x1fff_ffff {
            return Err(SchemeError::MalformedWire(format!(
                "invalid field number {field_number}"
            )));
        }
        let wire_type = (tag & 0x07) as u8;
        match wire_type {
            0 => {
                let _ = read_varint(&mut input)?;
            }
            1 => {
                if input.len() < 8 {
                    return Err(SchemeError::MalformedWire(
                        "unexpected EOF reading fixed64".into(),
                    ));
                }
                input = &input[8..];
            }
            2 => {
                let len = usize::try_from(read_varint(&mut input)?)
                    .map_err(|_| SchemeError::MalformedWire("length overflow".into()))?;
                if input.len() < len {
                    return Err(SchemeError::MalformedWire(
                        "unexpected EOF reading length-delimited field".into(),
                    ));
                }
                input = &input[len..];
            }
            5 => {
                if input.len() < 4 {
                    return Err(SchemeError::MalformedWire(
                        "unexpected EOF reading fixed32".into(),
                    ));
                }
                input = &input[4..];
            }
            other => {
                return Err(SchemeError::MalformedWire(format!(
                    "invalid or unsupported wire type {other}"
                )));
            }
        }
    }
    Ok(())
}

/// Decode a protobuf varint (up to 10 bytes, rejecting overflow and EOF).
fn read_varint(input: &mut &[u8]) -> Result<u64, SchemeError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for byte_idx in 0..10 {
        let (&b, rest) = input
            .split_first()
            .ok_or_else(|| SchemeError::MalformedWire("unexpected EOF in varint".into()))?;
        *input = rest;
        if byte_idx == 9 && b > 1 {
            return Err(SchemeError::MalformedWire("varint overflow".into()));
        }
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(SchemeError::MalformedWire("varint overflow".into()))
}

fn check_deterministic(
    desc: &MessageDescriptor,
    bytes: &[u8],
    mode: DeterministicMode,
) -> Result<(), SchemeError> {
    validate_raw_wire(bytes)?;
    let msg = DynamicMessage::decode(desc.clone(), bytes).map_err(map_decode_error)?;

    // Reject unknown fields at any depth (including inside decoded sub-messages and map entries).
    check_no_unknown_fields_in_message(&msg)?;
    check_no_unknown_fields_in_wire(desc, bytes)?;

    let encoded = encode_deterministic(desc, &msg, mode)?;
    if encoded == bytes {
        return Ok(());
    }

    let first_diff = first_diff_offset(bytes, &encoded);
    if let Some(err) = diagnose_wire(desc, bytes, 0, mode) {
        return Err(err);
    }

    Err(SchemeError::NonCanonical {
        offset: first_diff,
        rule: 2,
        detail: format!(
            "wire bytes differ from canonical encoding at offset {first_diff} (input len {}, canonical len {})",
            bytes.len(),
            encoded.len()
        ),
    })
}

fn first_diff_offset(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .zip(b.iter())
        .position(|(x, y)| x != y)
        .unwrap_or_else(|| a.len().min(b.len()))
}

fn check_no_unknown_fields_in_message(msg: &DynamicMessage) -> Result<(), SchemeError> {
    if let Some((field_number, _)) = msg.unknown_fields().next() {
        return Err(SchemeError::UnknownField { field_number });
    }
    for (_fd, val) in msg.fields() {
        check_no_unknown_fields_in_value(val)?;
    }
    Ok(())
}

fn check_no_unknown_fields_in_value(val: &ReflectValue) -> Result<(), SchemeError> {
    match val {
        ReflectValue::Message(sub) => check_no_unknown_fields_in_message(sub),
        ReflectValue::List(items) => {
            for item in items {
                check_no_unknown_fields_in_value(item)?;
            }
            Ok(())
        }
        ReflectValue::Map(entries) => {
            for v in entries.values() {
                check_no_unknown_fields_in_value(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Walk wire bytes recursively to catch unknown fields inside map entries (which
/// `buffa-reflect`'s `DynamicMessage::decode` skips without recording).
fn check_no_unknown_fields_in_wire(
    desc: &MessageDescriptor,
    mut input: &[u8],
) -> Result<(), SchemeError> {
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        let Some(field) = desc.get_field_by_number(field_number) else {
            return Err(SchemeError::UnknownField { field_number });
        };
        let payload = read_wire_payload(wire_type, &mut input)?;
        if wire_type == 2 {
            if field.is_map() {
                if let Kind::Message(entry_desc) = field.kind() {
                    check_no_unknown_fields_in_wire(&entry_desc, payload)?;
                }
            } else if let Kind::Message(sub_desc) = field.kind() {
                check_no_unknown_fields_in_wire(&sub_desc, payload)?;
            }
        }
    }
    Ok(())
}

fn read_wire_payload<'a>(wire_type: u8, input: &mut &'a [u8]) -> Result<&'a [u8], SchemeError> {
    match wire_type {
        0 => {
            let start = *input;
            let _ = read_varint(input)?;
            let consumed = start.len() - input.len();
            Ok(&start[..consumed])
        }
        1 => {
            if input.len() < 8 {
                return Err(SchemeError::MalformedWire("unexpected EOF in fixed64".into()));
            }
            let (head, rest) = input.split_at(8);
            *input = rest;
            Ok(head)
        }
        2 => {
            let len = usize::try_from(read_varint(input)?)
                .map_err(|_| SchemeError::MalformedWire("length overflow".into()))?;
            if input.len() < len {
                return Err(SchemeError::MalformedWire(
                    "unexpected EOF in length-delimited field".into(),
                ));
            }
            let (head, rest) = input.split_at(len);
            *input = rest;
            Ok(head)
        }
        5 => {
            if input.len() < 4 {
                return Err(SchemeError::MalformedWire("unexpected EOF in fixed32".into()));
            }
            let (head, rest) = input.split_at(4);
            *input = rest;
            Ok(head)
        }
        other => Err(SchemeError::MalformedWire(format!(
            "invalid wire type {other}"
        ))),
    }
}

fn encode_deterministic(
    desc: &MessageDescriptor,
    msg: &DynamicMessage,
    mode: DeterministicMode,
) -> Result<Vec<u8>, SchemeError> {
    if msg.descriptor() != *desc {
        return Err(SchemeError::Unsupported(format!(
            "message descriptor `{}` does not match target `{}`",
            msg.descriptor().full_name(),
            desc.full_name()
        )));
    }
    let mut out = Vec::new();
    encode_message(msg, mode, &mut out)?;
    Ok(out)
}

fn encode_message(
    msg: &DynamicMessage,
    mode: DeterministicMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if let Some((field_number, _)) = msg.unknown_fields().next() {
        return Err(SchemeError::UnknownField { field_number });
    }

    // Collect populated fields sorted by ascending field number (Rule 1).
    let mut sorted: BTreeMap<u32, (FieldDescriptor, &ReflectValue)> = BTreeMap::new();
    let mut seen_oneofs: HashSet<String> = HashSet::new();
    for (fd, val) in msg.fields() {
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
        sorted.insert(fd.number(), (fd, val));
    }

    for (_num, (fd, val)) in sorted {
        encode_field(&fd, val, mode, out)?;
    }
    Ok(())
}

fn encode_field(
    field: &FieldDescriptor,
    val: &ReflectValue,
    mode: DeterministicMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if field.is_map() {
        let ReflectValue::Map(entries) = val else {
            return Err(SchemeError::MalformedWire(format!(
                "expected map value for field {}",
                field.number()
            )));
        };
        return encode_map(field, entries, mode, out);
    }

    if field.is_list() {
        let ReflectValue::List(items) = val else {
            return Err(SchemeError::MalformedWire(format!(
                "expected list value for field {}",
                field.number()
            )));
        };
        return encode_list(field, items, mode, out);
    }

    let kind = field.kind();
    // Rule 4: Presence read from descriptor.
    // Explicit presence -> always written when set, even at default value.
    // Implicit presence -> written only when non-default.
    if !field_has_explicit_presence(field) && val.is_default(&kind) {
        return Ok(());
    }

    encode_singular(field.number(), &kind, val, mode, out)
}

fn encode_list(
    field: &FieldDescriptor,
    items: &[ReflectValue],
    mode: DeterministicMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    // Rule 3: Empty repeated field is omitted.
    if items.is_empty() {
        return Ok(());
    }
    let kind = field.kind();
    // Rule 3: Repeated numeric, enum, and bool fields are always written packed.
    if field.is_packable() {
        let mut packed = Vec::new();
        for item in items {
            write_scalar_payload(&kind, item, &mut packed)?;
        }
        encode_tag(field.number(), BuffaWireType::LengthDelimited, out);
        encode_varint(packed.len() as u64, out);
        out.extend_from_slice(&packed);
    } else {
        for item in items {
            encode_singular(field.number(), &kind, item, mode, out)?;
        }
    }
    Ok(())
}

fn encode_map(
    field: &FieldDescriptor,
    entries: &HashMap<ReflectMapKey, ReflectValue>,
    mode: DeterministicMode,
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

    // Rule 5: Sort entries by key (numeric for signed/unsigned ints, bytewise UTF-8 for
    // strings, false < true for bool). `buffa_reflect::MapKey`'s `Ord` matches this order.
    let mut sorted_entries: Vec<(&ReflectMapKey, &ReflectValue)> = entries.iter().collect();
    sorted_entries.sort_by_key(|(a, _)| *a);

    for (k, v) in sorted_entries {
        let mut entry_buf = Vec::new();
        let key_val = map_key_to_value(k);
        match mode {
            DeterministicMode::Canonical => {
                // Rule 5: Key (field 1) then value (field 2), both always present.
                encode_singular(1, &key_kind, &key_val, mode, &mut entry_buf)?;
                encode_singular(2, &val_kind, v, mode, &mut entry_buf)?;
            }
            DeterministicMode::CosmosAdr027 => {
                // ADR-027: proto3 default omission inside map entries (message values are
                // always written when present; scalar/string/bytes omit default).
                if !key_val.is_default(&key_kind) {
                    encode_singular(1, &key_kind, &key_val, mode, &mut entry_buf)?;
                }
                if matches!(val_kind, Kind::Message(_)) || !v.is_default(&val_kind) {
                    encode_singular(2, &val_kind, v, mode, &mut entry_buf)?;
                }
            }
        }
        encode_tag(field.number(), BuffaWireType::LengthDelimited, out);
        encode_varint(entry_buf.len() as u64, out);
        out.extend_from_slice(&entry_buf);
    }
    Ok(())
}

fn encode_singular(
    field_number: u32,
    kind: &Kind,
    val: &ReflectValue,
    mode: DeterministicMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    match (kind, val) {
        (Kind::Message(_), ReflectValue::Message(sub)) => {
            let mut sub_buf = Vec::new();
            encode_message(sub, mode, &mut sub_buf)?;
            encode_tag(field_number, BuffaWireType::LengthDelimited, out);
            encode_varint(sub_buf.len() as u64, out);
            out.extend_from_slice(&sub_buf);
            Ok(())
        }
        (Kind::String, ReflectValue::String(s)) => {
            encode_tag(field_number, BuffaWireType::LengthDelimited, out);
            encode_varint(s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        // Rule 8: `bytes` fields are written verbatim without decoding or canonicalizing.
        (Kind::Bytes, ReflectValue::Bytes(b)) => {
            encode_tag(field_number, BuffaWireType::LengthDelimited, out);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b.as_ref());
            Ok(())
        }
        _ => {
            encode_tag(field_number, wire_type_for(kind), out);
            write_scalar_payload(kind, val, out)
        }
    }
}

fn write_scalar_payload(
    kind: &Kind,
    val: &ReflectValue,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    match (kind, val) {
        (Kind::Bool, ReflectValue::Bool(b)) => encode_varint(u64::from(*b), out),
        // Rule 2: negative int32/enum uses 10-byte two's complement (`i32 as i64 as u64`).
        (Kind::Int32, ReflectValue::I32(v)) => encode_varint(*v as i64 as u64, out),
        (Kind::Int64, ReflectValue::I64(v)) => encode_varint(*v as u64, out),
        (Kind::Uint32, ReflectValue::U32(v)) => encode_varint(u64::from(*v), out),
        (Kind::Uint64, ReflectValue::U64(v)) => encode_varint(*v, out),
        (Kind::Sint32, ReflectValue::I32(v)) => encode_varint(u64::from(zigzag32(*v)), out),
        (Kind::Sint64, ReflectValue::I64(v)) => encode_varint(zigzag64(*v), out),
        (Kind::Enum(_), ReflectValue::EnumNumber(v)) => encode_varint(*v as i64 as u64, out),
        (Kind::Fixed64, ReflectValue::U64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Kind::Sfixed64, ReflectValue::I64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Kind::Double, ReflectValue::F64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Kind::Fixed32, ReflectValue::U32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Kind::Sfixed32, ReflectValue::I32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (Kind::Float, ReflectValue::F32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        _ => {
            return Err(SchemeError::MalformedWire(format!(
                "value {val:?} does not match field kind {kind:?}"
            )));
        }
    }
    Ok(())
}

fn encode_tag(field_number: u32, wire_type: BuffaWireType, out: &mut Vec<u8>) {
    Tag::new(field_number, wire_type).encode(out);
}

fn wire_type_for(kind: &Kind) -> BuffaWireType {
    match kind {
        Kind::Bool
        | Kind::Int32
        | Kind::Int64
        | Kind::Uint32
        | Kind::Uint64
        | Kind::Sint32
        | Kind::Sint64
        | Kind::Enum(_) => BuffaWireType::Varint,
        Kind::Fixed64 | Kind::Sfixed64 | Kind::Double => BuffaWireType::Fixed64,
        Kind::Fixed32 | Kind::Sfixed32 | Kind::Float => BuffaWireType::Fixed32,
        Kind::String | Kind::Bytes | Kind::Message(_) => BuffaWireType::LengthDelimited,
        _ => BuffaWireType::LengthDelimited,
    }
}

#[inline]
fn zigzag32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

#[inline]
fn zigzag64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn map_key_to_value(key: &ReflectMapKey) -> ReflectValue {
    match key {
        ReflectMapKey::Bool(b) => ReflectValue::Bool(*b),
        ReflectMapKey::I32(v) => ReflectValue::I32(*v),
        ReflectMapKey::I64(v) => ReflectValue::I64(*v),
        ReflectMapKey::U32(v) => ReflectValue::U32(*v),
        ReflectMapKey::U64(v) => ReflectValue::U64(*v),
        ReflectMapKey::String(s) => ReflectValue::String(s.clone()),
    }
}

/// Determine whether a singular field has explicit presence from its descriptor (respecting
/// Edition 2023 `features.field_presence` overrides in addition to `FieldDescriptor::supports_presence`).
fn field_has_explicit_presence(field: &FieldDescriptor) -> bool {
    if field.is_list() || field.is_map() {
        return false;
    }
    if field.containing_oneof().is_some() || matches!(field.kind(), Kind::Message(_)) {
        return true;
    }
    if let Some(opts) = field.descriptor_proto().options.as_option()
        && let Some(features) = opts.features.as_option()
        && let Some(fp) = features.field_presence
    {
        match fp {
            FieldPresence::EXPLICIT | FieldPresence::LEGACY_REQUIRED => return true,
            FieldPresence::IMPLICIT => return false,
            FieldPresence::FIELD_PRESENCE_UNKNOWN => {}
        }
    }
    if let Some(opts) = field.parent_message().descriptor_proto().options.as_option()
        && let Some(features) = opts.features.as_option()
        && let Some(fp) = features.field_presence
    {
        match fp {
            FieldPresence::EXPLICIT | FieldPresence::LEGACY_REQUIRED => return true,
            FieldPresence::IMPLICIT => return false,
            FieldPresence::FIELD_PRESENCE_UNKNOWN => {}
        }
    }
    if let Some(opts) = field
        .parent_message()
        .parent_file()
        .descriptor_proto()
        .options
        .as_option()
        && let Some(features) = opts.features.as_option()
        && let Some(fp) = features.field_presence
    {
        match fp {
            FieldPresence::EXPLICIT | FieldPresence::LEGACY_REQUIRED => return true,
            FieldPresence::IMPLICIT => return false,
            FieldPresence::FIELD_PRESENCE_UNKNOWN => {}
        }
    }
    field.supports_presence()
}

// ── Diagnostic wire scanner for accurate NonCanonical { offset, rule, detail } ──

fn minimal_varint_len(v: u64) -> usize {
    let mut n = v;
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

fn read_varint_with_len(input: &mut &[u8]) -> Result<(u64, usize), SchemeError> {
    let before = input.len();
    let v = read_varint(input)?;
    Ok((v, before - input.len()))
}

fn diagnose_wire(
    desc: &MessageDescriptor,
    bytes: &[u8],
    base_offset: usize,
    mode: DeterministicMode,
) -> Option<SchemeError> {
    let mut cursor = bytes;
    let mut last_field_number: Option<u32> = None;
    let mut seen_fields: HashSet<u32> = HashSet::new();
    let mut seen_oneofs: HashMap<String, u32> = HashMap::new();
    let mut last_map_keys: HashMap<u32, ReflectMapKey> = HashMap::new();
    let mut seen_map_keys: HashMap<u32, HashSet<ReflectMapKey>> = HashMap::new();

    while !cursor.is_empty() {
        let record_offset = base_offset + (bytes.len() - cursor.len());
        let (tag, tag_len) = read_varint_with_len(&mut cursor).ok()?;
        if tag_len != minimal_varint_len(tag) {
            return Some(SchemeError::NonCanonical {
                offset: record_offset,
                rule: 2,
                detail: format!("non-minimal tag varint ({tag_len} bytes)"),
            });
        }

        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        let field = desc.get_field_by_number(field_number)?;

        // Rule 1: Ascending field order, duplicate singular, non-consecutive repeated.
        if let Some(prev) = last_field_number {
            if field_number < prev {
                return Some(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 1,
                    detail: format!(
                        "field {field_number} appears after higher field {prev}"
                    ),
                });
            }
            if field_number == prev && !field.is_list() && !field.is_map() {
                return Some(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 1,
                    detail: format!("duplicate singular field {field_number}"),
                });
            }
        }
        if !field.is_list() && !field.is_map() && !seen_fields.insert(field_number) {
            return Some(SchemeError::NonCanonical {
                offset: record_offset,
                rule: 1,
                detail: format!("duplicate singular field {field_number}"),
            });
        }
        if (field.is_list() || field.is_map())
            && last_field_number != Some(field_number)
            && !seen_fields.insert(field_number)
        {
            return Some(SchemeError::NonCanonical {
                offset: record_offset,
                rule: 1,
                detail: format!("non-consecutive repeated field {field_number}"),
            });
        }

        // Rule 6: At most one oneof member on wire.
        if let Some(oneof) = field.containing_oneof()
            && !oneof.is_synthetic()
        {
            if let Some(&prev_member) = seen_oneofs.get(oneof.name())
                && prev_member != field_number
            {
                return Some(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 6,
                    detail: format!(
                        "oneof `{}` has multiple members on wire ({prev_member} and {field_number})",
                        oneof.name()
                    ),
                });
            }
            seen_oneofs.insert(oneof.name().to_owned(), field_number);
        }

        last_field_number = Some(field_number);

        // Rule 3: Repeated packable fields must be packed, and non-empty.
        if field.is_list() && field.is_packable() {
            if wire_type != 2 {
                return Some(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 3,
                    detail: format!("repeated packable field {field_number} is unpacked"),
                });
            }
            let len_offset = base_offset + (bytes.len() - cursor.len());
            let (len, len_bytes) = read_varint_with_len(&mut cursor).ok()?;
            if len_bytes != minimal_varint_len(len) {
                return Some(SchemeError::NonCanonical {
                    offset: len_offset,
                    rule: 2,
                    detail: format!("non-minimal length varint ({len_bytes} bytes)"),
                });
            }
            if len == 0 {
                return Some(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 3,
                    detail: format!("empty packed repeated field {field_number} must be omitted"),
                });
            }
            let payload_len = usize::try_from(len).ok()?;
            let payload_offset = base_offset + (bytes.len() - cursor.len());
            let (payload, rest) = cursor.split_at(payload_len);
            cursor = rest;
            if let Some(err) = diagnose_packed_elements(&field.kind(), payload, payload_offset) {
                return Some(err);
            }
            continue;
        }

        let allow_default_in_entry =
            desc.is_map_entry() && mode == DeterministicMode::Canonical;

        // Inspect payload for varint minimality, implicit presence default, maps, and nested messages.
        match wire_type {
            0 => {
                let val_offset = base_offset + (bytes.len() - cursor.len());
                let (v, v_len) = read_varint_with_len(&mut cursor).ok()?;
                if v_len != minimal_varint_len(v) {
                    return Some(SchemeError::NonCanonical {
                        offset: val_offset,
                        rule: 2,
                        detail: format!("non-minimal value varint ({v_len} bytes)"),
                    });
                }
                if matches!(field.kind(), Kind::Bool) && v > 1 {
                    return Some(SchemeError::NonCanonical {
                        offset: val_offset,
                        rule: 2,
                        detail: format!("non-canonical bool varint {v} (expected 0 or 1)"),
                    });
                }
                if matches!(field.kind(), Kind::Int32 | Kind::Enum(_))
                    && (v as i32) < 0
                    && v != (v as i32 as i64 as u64)
                {
                    return Some(SchemeError::NonCanonical {
                        offset: val_offset,
                        rule: 2,
                        detail: "negative int32/enum must use 10-byte two's complement".into(),
                    });
                }
                if !allow_default_in_entry && !field_has_explicit_presence(&field) && v == 0 {
                    return Some(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 4,
                        detail: format!(
                            "implicit-presence field {field_number} written with default value"
                        ),
                    });
                }
            }
            1 => {
                let (raw, rest) = cursor.split_at(8);
                cursor = rest;
                if !allow_default_in_entry
                    && !field_has_explicit_presence(&field)
                    && is_zero_fixed64(&field.kind(), raw)
                {
                    return Some(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 4,
                        detail: format!(
                            "implicit-presence field {field_number} written with default value"
                        ),
                    });
                }
            }
            5 => {
                let (raw, rest) = cursor.split_at(4);
                cursor = rest;
                if !allow_default_in_entry
                    && !field_has_explicit_presence(&field)
                    && is_zero_fixed32(&field.kind(), raw)
                {
                    return Some(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 4,
                        detail: format!(
                            "implicit-presence field {field_number} written with default value"
                        ),
                    });
                }
            }
            2 => {
                let len_offset = base_offset + (bytes.len() - cursor.len());
                let (len, len_bytes) = read_varint_with_len(&mut cursor).ok()?;
                if len_bytes != minimal_varint_len(len) {
                    return Some(SchemeError::NonCanonical {
                        offset: len_offset,
                        rule: 2,
                        detail: format!("non-minimal length varint ({len_bytes} bytes)"),
                    });
                }
                let payload_len = usize::try_from(len).ok()?;
                let payload_offset = base_offset + (bytes.len() - cursor.len());
                let (payload, rest) = cursor.split_at(payload_len);
                cursor = rest;

                if field.is_map() {
                    if let Kind::Message(entry_desc) = field.kind() {
                        let key = match diagnose_map_entry(
                            &entry_desc,
                            payload,
                            payload_offset,
                            record_offset,
                            mode,
                        ) {
                            Ok(k) => k,
                            Err(err) => return Some(err),
                        };
                        if let Some(prev_key) = last_map_keys.get(&field_number) {
                            if &key == prev_key
                                || seen_map_keys
                                    .get(&field_number)
                                    .is_some_and(|s| s.contains(&key))
                            {
                                return Some(SchemeError::NonCanonical {
                                    offset: record_offset,
                                    rule: 5,
                                    detail: format!(
                                        "duplicate map key in field {field_number}"
                                    ),
                                });
                            }
                            if &key < prev_key {
                                return Some(SchemeError::NonCanonical {
                                    offset: record_offset,
                                    rule: 5,
                                    detail: format!(
                                        "map entries in field {field_number} are not sorted by key"
                                    ),
                                });
                            }
                        }
                        seen_map_keys
                            .entry(field_number)
                            .or_default()
                            .insert(key.clone());
                        last_map_keys.insert(field_number, key);
                    }
                } else if let Kind::Message(sub_desc) = field.kind() {
                    if let Some(err) = diagnose_wire(&sub_desc, payload, payload_offset, mode) {
                        return Some(err);
                    }
                } else if !field.is_list()
                    && !allow_default_in_entry
                    && !field_has_explicit_presence(&field)
                    && payload.is_empty()
                {
                    return Some(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 4,
                        detail: format!(
                            "implicit-presence field {field_number} written with empty default"
                        ),
                    });
                }
            }
            _ => {}
        }
    }

    None
}

fn diagnose_packed_elements(
    kind: &Kind,
    payload: &[u8],
    base_offset: usize,
) -> Option<SchemeError> {
    if wire_type_for(kind) != BuffaWireType::Varint {
        return None;
    }
    let mut cursor = payload;
    while !cursor.is_empty() {
        let elem_offset = base_offset + (payload.len() - cursor.len());
        let (v, v_len) = read_varint_with_len(&mut cursor).ok()?;
        if v_len != minimal_varint_len(v) {
            return Some(SchemeError::NonCanonical {
                offset: elem_offset,
                rule: 2,
                detail: format!("non-minimal varint in packed repeated field ({v_len} bytes)"),
            });
        }
        if matches!(kind, Kind::Bool) && v > 1 {
            return Some(SchemeError::NonCanonical {
                offset: elem_offset,
                rule: 2,
                detail: format!("non-canonical bool varint {v} in packed repeated field"),
            });
        }
    }
    None
}

fn diagnose_map_entry(
    entry_desc: &MessageDescriptor,
    payload: &[u8],
    payload_offset: usize,
    record_offset: usize,
    mode: DeterministicMode,
) -> Result<ReflectMapKey, SchemeError> {
    if let Some(err) = diagnose_wire(entry_desc, payload, payload_offset, mode) {
        return Err(err);
    }

    // Check presence of key (field 1) and value (field 2) according to scheme mode.
    let mut cursor = payload;
    let mut saw_key = false;
    let mut saw_val = false;
    while !cursor.is_empty() {
        let (tag, _) = read_varint_with_len(&mut cursor)?;
        let num = (tag >> 3) as u32;
        let wt = (tag & 0x07) as u8;
        let _ = read_wire_payload(wt, &mut cursor)?;
        match num {
            1 => saw_key = true,
            2 => saw_val = true,
            _ => {}
        }
    }
    if mode == DeterministicMode::Canonical && (!saw_key || !saw_val) {
        return Err(SchemeError::NonCanonical {
            offset: record_offset,
            rule: 5,
            detail: "map entry must contain both key (field 1) and value (field 2)".into(),
        });
    }

    let entry_msg = DynamicMessage::decode(entry_desc.clone(), payload).map_err(map_decode_error)?;
    let key_field = entry_desc
        .get_field_by_number(1)
        .ok_or_else(|| SchemeError::MalformedWire("map entry missing key field 1".into()))?;
    let key_val = entry_msg.get_field(&key_field);
    value_to_reflect_map_key(&key_val).ok_or_else(|| {
        SchemeError::MalformedWire("invalid map key type in map entry".into())
    })
}

fn value_to_reflect_map_key(val: &ReflectValue) -> Option<ReflectMapKey> {
    Some(match val {
        ReflectValue::Bool(b) => ReflectMapKey::Bool(*b),
        ReflectValue::I32(v) => ReflectMapKey::I32(*v),
        ReflectValue::I64(v) => ReflectMapKey::I64(*v),
        ReflectValue::U32(v) => ReflectMapKey::U32(*v),
        ReflectValue::U64(v) => ReflectMapKey::U64(*v),
        ReflectValue::String(s) => ReflectMapKey::String(s.clone()),
        _ => return None,
    })
}

fn is_zero_fixed64(kind: &Kind, raw: &[u8]) -> bool {
    let arr: [u8; 8] = raw.try_into().unwrap_or([0; 8]);
    match kind {
        Kind::Double => f64::from_le_bytes(arr) == 0.0,
        _ => u64::from_le_bytes(arr) == 0,
    }
}

fn is_zero_fixed32(kind: &Kind, raw: &[u8]) -> bool {
    let arr: [u8; 4] = raw.try_into().unwrap_or([0; 4]);
    match kind {
        Kind::Float => f32::from_le_bytes(arr) == 0.0,
        _ => u32::from_le_bytes(arr) == 0,
    }
}
