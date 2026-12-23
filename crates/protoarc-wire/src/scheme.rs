// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protobuf wire encoding schemes: verification (`check`) and deterministic encoding
//! (`encode` over `DynamicMessage`, `encode_node` over `ProtoNode`).
//!
//! Each scheme implements [`EncodingScheme`] with a stable name and version:
//! - [`ExactScheme`] (`protoarc.encoding.Exact` `1.0.0`)
//! - [`CanonicalScheme`] (`protoarc.encoding.Canonical` `1.0.0`)
//! - [`DeclaredScheme`] (`protoarc.encoding.Declared` `1.0.0`)
//! - [`CosmosAdr027Scheme`] (`protoarc.encoding.CosmosAdr027` `1.0.0`)
//! - [`ImplementationScheme`] (`protoarc.encoding.Implementation` `1.0.0`)
//! - Callers may also implement [`EncodingScheme`] directly for custom schemes.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use buffa::encoding::encode_varint;
use buffa::unknown_fields::{UnknownField as BuffaUnknownField, UnknownFieldData};
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, FieldDescriptor, FieldKind, MapKey as ReflectMapKey, MapValue,
    MessageDescriptor, ReflectMessage, ScalarType, SingularKind, Value as ReflectValue,
};
use thiserror::Error;

use protoarc_tree::{
    FieldValue, MapKey, NodeKind, NodeRef, ProtoNode, RedactionMode, Scalar, UnknownField, WireType,
};

use crate::wire::{
    DecodeMode, encode_tag, encode_unknown_fields, field_has_explicit_presence, from_wire,
    is_canonical_default_value, is_cosmos_default_scalar, is_packable_singular, parse_field_number,
    parse_wire_type, read_varint, read_wire_payload, validate_message_wire, wire_type_for_singular,
    zigzag32, zigzag64,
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
pub trait EncodingScheme {
    /// Stable scheme name (e.g. `"protoarc.encoding.Canonical"`).
    fn name(&self) -> &str;

    /// SemVer version of this scheme definition (e.g. `"1.0.0"`).
    fn version(&self) -> &str;

    /// Verify that `bytes` conforms to this scheme for message type `desc` in `pool`.
    fn check(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
    ) -> Result<(), SchemeError>;

    /// Encode `msg` (of type `desc`) into wire bytes conforming to this scheme.
    fn encode(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError>;

    /// Encode a [`ProtoNode`] (of type `desc`) into wire bytes conforming to this scheme.
    fn encode_node(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError>;
}

/// Exact wire scheme (`protoarc.encoding.Exact` `1.0.0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExactScheme;

impl EncodingScheme for ExactScheme {
    fn name(&self) -> &str {
        "protoarc.encoding.Exact"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn check(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
    ) -> Result<(), SchemeError> {
        validate_message_wire(pool, desc, bytes, DecodeMode::Exact)
    }

    fn encode(
        &self,
        _pool: &DescriptorPool,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        if msg.message_descriptor().full_name() != desc.full_name() {
            return Err(SchemeError::Unsupported(format!(
                "message descriptor `{}` does not match target `{}`",
                msg.message_descriptor().full_name(),
                desc.full_name()
            )));
        }
        Ok(msg.encode_to_vec())
    }

    fn encode_node(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        let mut out = Vec::new();
        encode_proto_node(pool, desc, node, EncodeMode::Exact, &mut out)?;
        Ok(out)
    }
}

/// Canonical protobuf encoding scheme (`protoarc.encoding.Canonical` `1.0.0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanonicalScheme;

impl EncodingScheme for CanonicalScheme {
    fn name(&self) -> &str {
        "protoarc.encoding.Canonical"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn check(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
    ) -> Result<(), SchemeError> {
        validate_message_wire(pool, desc, bytes, DecodeMode::Canonical)
    }

    fn encode(
        &self,
        _pool: &DescriptorPool,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        encode_dynamic_deterministic(desc, msg, EncodeMode::Canonical)
    }

    fn encode_node(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        let mut out = Vec::new();
        encode_proto_node(pool, desc, node, EncodeMode::Canonical, &mut out)?;
        Ok(out)
    }
}

/// Deterministic normal-form scheme preserving unknown fields and each field's declared packing
/// (`protoarc.encoding.Declared` `1.0.0`).
///
/// Matches typed protobuf encoding (`buffa` / `prost` with `preserve_unknown_fields(true)`):
/// - Known fields in ascending field-number order, deterministic sorted map keys, canonical
///   implicit-default omission (`+0.0` omitted, `-0.0` preserved), and single-oneof enforcement.
/// - Repeated scalar fields follow `field.is_packed()` (packed for proto3 / Edition 2023 default
///   / `[packed = true]`; unpacked for proto2 default / `[packed = false]` / Edition 2023
///   `EXPANDED`).
/// - Unknown fields are preserved and emitted after known fields in original wire order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeclaredScheme;

impl EncodingScheme for DeclaredScheme {
    fn name(&self) -> &str {
        "protoarc.encoding.Declared"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn check(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
    ) -> Result<(), SchemeError> {
        ExactScheme.check(pool, desc, bytes)?;
        check_wire_no_implicit_defaults(pool, desc, bytes, 0)?;
        let arc = from_wire(pool, desc, bytes, RedactionMode::None)
            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
        let mut reencoded = Vec::new();
        encode_proto_node(pool, desc, arc.root(), EncodeMode::Declared, &mut reencoded)?;
        if reencoded == bytes {
            return Ok(());
        }
        let offset = bytes
            .iter()
            .zip(reencoded.iter())
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| bytes.len().min(reencoded.len()));
        Err(SchemeError::NonCanonical {
            offset,
            rule: 1,
            detail: "wire bytes differ from declared-packing unknown-preserving normal form".into(),
        })
    }

    fn encode(
        &self,
        _pool: &DescriptorPool,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        encode_dynamic_deterministic(desc, msg, EncodeMode::Declared)
    }

    fn encode_node(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        let mut out = Vec::new();
        encode_proto_node(pool, desc, node, EncodeMode::Declared, &mut out)?;
        Ok(out)
    }
}

/// Cosmos ADR-027 deterministic protobuf encoding scheme
/// (`protoarc.encoding.CosmosAdr027` `1.0.0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CosmosAdr027Scheme;

impl EncodingScheme for CosmosAdr027Scheme {
    fn name(&self) -> &str {
        "protoarc.encoding.CosmosAdr027"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn check(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
    ) -> Result<(), SchemeError> {
        validate_message_wire(pool, desc, bytes, DecodeMode::CosmosAdr027)
    }

    fn encode(
        &self,
        _pool: &DescriptorPool,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        encode_dynamic_deterministic(desc, msg, EncodeMode::CosmosAdr027)
    }

    fn encode_node(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        let mut out = Vec::new();
        encode_proto_node(pool, desc, node, EncodeMode::CosmosAdr027, &mut out)?;
        Ok(out)
    }
}

// ── ImplementationScheme (§8.2) ─────────────────────────────────────────────

/// Semantic version (`major.minor.patch[-prerelease]`) with SemVer 2.0.0 precedence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageSemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub prerelease: Option<String>,
}

impl PackageSemVer {
    pub fn new(
        major: u32,
        minor: u32,
        patch: u32,
        prerelease: Option<String>,
    ) -> Result<Self, SchemeError> {
        if let Some(ref pre) = prerelease
            && (pre.is_empty() || pre.split('.').any(|seg| seg.is_empty()))
        {
            return Err(SchemeError::Unsupported(
                "invalid prerelease identifier in PackageSemVer".into(),
            ));
        }
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    pub const fn stable(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
            prerelease: None,
        }
    }
}

impl Ord for PackageSemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => cmp_prerelease(a, b),
            })
    }
}

impl PartialOrd for PackageSemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn cmp_prerelease(a: &str, b: &str) -> Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let da = !sa.is_empty() && sa.bytes().all(|c| c.is_ascii_digit());
                let db = !sb.is_empty() && sb.bytes().all(|c| c.is_ascii_digit());
                let ord = match (da, db) {
                    (true, true) => {
                        let na: u128 = sa.parse().unwrap_or(u128::MAX);
                        let nb: u128 = sb.parse().unwrap_or(u128::MAX);
                        na.cmp(&nb).then_with(|| sa.cmp(sb))
                    }
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    (false, false) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// Half-open version range `[min, max)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PackageVersionRange {
    pub min: Option<PackageSemVer>,
    pub max: Option<PackageSemVer>,
}

impl PackageVersionRange {
    pub fn new(
        min: Option<PackageSemVer>,
        max: Option<PackageSemVer>,
    ) -> Result<Self, SchemeError> {
        if let (Some(lo), Some(hi)) = (&min, &max)
            && lo >= hi
        {
            return Err(SchemeError::Unsupported(
                "version range min must be strictly less than max".into(),
            ));
        }
        Ok(Self { min, max })
    }

    pub fn contains(&self, ver: &PackageSemVer) -> bool {
        if let Some(ref min) = self.min
            && ver < min
        {
            return false;
        }
        if let Some(ref max) = self.max
            && ver >= max
        {
            return false;
        }
        true
    }
}

/// Implementation-defined encoding scheme (`protoarc.encoding.Implementation` `1.0.0`).
///
/// Parameterized by `(ecosystem, package, versions, options)`. Verified for the linked
/// `("cargo", "buffa", [0.9.0, 0.10.0), [])` release profile; unverified packages, ranges,
/// or options return [`SchemeError::Unsupported`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImplementationScheme {
    ecosystem: String,
    package: String,
    versions: Option<PackageVersionRange>,
    options: Vec<String>,
}

impl ImplementationScheme {
    /// Construct and validate an [`ImplementationScheme`].
    pub fn new(
        ecosystem: impl Into<String>,
        package: impl Into<String>,
        versions: Option<PackageVersionRange>,
        options: Vec<String>,
    ) -> Result<Self, SchemeError> {
        let ecosystem = ecosystem.into();
        let package = package.into();
        if ecosystem.trim().is_empty() {
            return Err(SchemeError::Unsupported(
                "ImplementationScheme requires non-empty ecosystem".into(),
            ));
        }
        if package.trim().is_empty() {
            return Err(SchemeError::Unsupported(
                "ImplementationScheme requires non-empty package".into(),
            ));
        }
        if let Some(ref r) = versions
            && let (Some(lo), Some(hi)) = (&r.min, &r.max)
            && lo >= hi
        {
            return Err(SchemeError::Unsupported(
                "version range min must be strictly less than max".into(),
            ));
        }
        Ok(Self {
            ecosystem,
            package,
            versions,
            options,
        })
    }

    /// Convenience constructor for the linked `cargo / buffa [0.9.0, 0.10.0)` encoder.
    pub fn buffa_0_9() -> Self {
        Self {
            ecosystem: "cargo".to_owned(),
            package: "buffa".to_owned(),
            versions: Some(PackageVersionRange {
                min: Some(PackageSemVer::stable(0, 9, 0)),
                max: Some(PackageSemVer::stable(0, 10, 0)),
            }),
            options: Vec::new(),
        }
    }

    pub fn ecosystem(&self) -> &str {
        &self.ecosystem
    }

    pub fn package(&self) -> &str {
        &self.package
    }

    pub fn versions(&self) -> Option<&PackageVersionRange> {
        self.versions.as_ref()
    }

    pub fn options(&self) -> &[String] {
        &self.options
    }

    fn verify_supported_profile(&self) -> Result<(), SchemeError> {
        if self.ecosystem != "cargo" || self.package != "buffa" {
            return Err(SchemeError::Unsupported(format!(
                "unverified implementation scheme `{}:{}`",
                self.ecosystem, self.package
            )));
        }
        if !self.options.is_empty() {
            return Err(SchemeError::Unsupported(format!(
                "unsupported buffa encoding options: {:?}",
                self.options
            )));
        }
        let buffa_ver = PackageSemVer::stable(0, 9, 2);
        let min_supported = PackageSemVer::stable(0, 9, 0);
        let max_supported = PackageSemVer::stable(0, 10, 0);
        let Some(ref range) = self.versions else {
            return Err(SchemeError::Unsupported(
                "unbounded ImplementationScheme version range is not verified".into(),
            ));
        };
        let min_ok = range.min.as_ref().is_some_and(|m| m >= &min_supported);
        let max_ok = range.max.as_ref().is_some_and(|m| m <= &max_supported);
        if !(min_ok && max_ok && range.contains(&buffa_ver)) {
            return Err(SchemeError::Unsupported(
                "ImplementationScheme version range does not fall within verified cargo/buffa [0.9.0, 0.10.0)"
                    .into(),
            ));
        }
        Ok(())
    }
}

impl EncodingScheme for ImplementationScheme {
    fn name(&self) -> &str {
        "protoarc.encoding.Implementation"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn check(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
    ) -> Result<(), SchemeError> {
        self.verify_supported_profile()?;
        ExactScheme.check(pool, desc, bytes)?;
        check_wire_no_implicit_defaults(pool, desc, bytes, 0)?;
        let arc = from_wire(pool, desc, bytes, RedactionMode::None)
            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
        let mut reencoded = Vec::new();
        encode_proto_node(pool, desc, arc.root(), EncodeMode::Buffa09, &mut reencoded)?;
        if reencoded == bytes {
            return Ok(());
        }
        let offset = bytes
            .iter()
            .zip(reencoded.iter())
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| bytes.len().min(reencoded.len()));
        Err(SchemeError::NonCanonical {
            offset,
            rule: 1,
            detail: "wire bytes differ from verified cargo/buffa 0.9.x output".into(),
        })
    }

    fn encode(
        &self,
        _pool: &DescriptorPool,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        self.verify_supported_profile()?;
        if msg.message_descriptor().full_name() != desc.full_name() {
            return Err(SchemeError::Unsupported(format!(
                "message descriptor `{}` does not match target `{}`",
                msg.message_descriptor().full_name(),
                desc.full_name()
            )));
        }
        let mut out = Vec::new();
        encode_dynamic_buffa09(msg, &mut out)?;
        Ok(out)
    }

    fn encode_node(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        self.verify_supported_profile()?;
        let mut out = Vec::new();
        encode_proto_node(pool, desc, node, EncodeMode::Buffa09, &mut out)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncodeMode {
    Exact,
    Canonical,
    Declared,
    CosmosAdr027,
    Buffa09,
}

/// Scan raw wire bytes (already validated by `ExactScheme`) to reject any implicit-presence
/// singular field written on the wire with its default value (rule 4).
fn check_wire_no_implicit_defaults(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    bytes: &[u8],
    base_offset: usize,
) -> Result<(), SchemeError> {
    let mut cursor = bytes;
    while !cursor.is_empty() {
        let record_offset = base_offset + (bytes.len() - cursor.len());
        let (tag, _) =
            read_varint(&mut cursor).map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
        let field_number =
            parse_field_number(tag).map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
        let wire_type =
            parse_wire_type(tag).map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
        let payload = read_wire_payload(wire_type, &mut cursor)
            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
        let Some(field) = desc.field(field_number) else {
            continue;
        };
        match field.kind() {
            FieldKind::Map { value, .. } => {
                if let SingularKind::Message(sub_idx) = value {
                    let sub_desc = pool.message(sub_idx);
                    let mut entry_cursor = payload;
                    while !entry_cursor.is_empty() {
                        let (etag, _) = read_varint(&mut entry_cursor)
                            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
                        let enum_num = parse_field_number(etag)
                            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
                        let ewt = parse_wire_type(etag)
                            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
                        let epayload = read_wire_payload(ewt, &mut entry_cursor)
                            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
                        if enum_num == 2 && ewt == WireType::LengthDelimited {
                            check_wire_no_implicit_defaults(
                                pool,
                                sub_desc,
                                epayload,
                                record_offset,
                            )?;
                        }
                    }
                }
            }
            FieldKind::List(SingularKind::Message(sub_idx)) => {
                check_wire_no_implicit_defaults(
                    pool,
                    pool.message(sub_idx),
                    payload,
                    record_offset,
                )?;
            }
            FieldKind::List(_) => {}
            FieldKind::Singular(SingularKind::Message(sub_idx)) => {
                check_wire_no_implicit_defaults(
                    pool,
                    pool.message(sub_idx),
                    payload,
                    record_offset,
                )?;
            }
            FieldKind::Singular(sk) => {
                if !field_has_explicit_presence(field) {
                    let is_default = match sk {
                        SingularKind::Scalar(ScalarType::String | ScalarType::Bytes) => {
                            payload.is_empty()
                        }
                        SingularKind::Scalar(
                            ScalarType::Bool
                            | ScalarType::Int32
                            | ScalarType::Int64
                            | ScalarType::Uint32
                            | ScalarType::Uint64
                            | ScalarType::Sint32
                            | ScalarType::Sint64,
                        )
                        | SingularKind::Enum(_) => {
                            let mut p = payload;
                            read_varint(&mut p).is_ok_and(|(v, _)| v == 0)
                        }
                        SingularKind::Scalar(
                            ScalarType::Fixed32 | ScalarType::Sfixed32 | ScalarType::Float,
                        ) => payload == [0, 0, 0, 0],
                        SingularKind::Scalar(
                            ScalarType::Fixed64 | ScalarType::Sfixed64 | ScalarType::Double,
                        ) => payload == [0, 0, 0, 0, 0, 0, 0, 0],
                        SingularKind::Message(_) => false,
                    };
                    if is_default {
                        return Err(SchemeError::NonCanonical {
                            offset: record_offset,
                            rule: 4,
                            detail: format!(
                                "implicit-presence field {field_number} written with default value"
                            ),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

// ── DynamicMessage deterministic encoder ────────────────────────────────────

fn encode_dynamic_deterministic(
    desc: &MessageDescriptor,
    msg: &DynamicMessage,
    mode: EncodeMode,
) -> Result<Vec<u8>, SchemeError> {
    if msg.message_descriptor().full_name() != desc.full_name() {
        return Err(SchemeError::Unsupported(format!(
            "message descriptor `{}` does not match target `{}`",
            msg.message_descriptor().full_name(),
            desc.full_name()
        )));
    }
    let mut out = Vec::new();
    encode_dynamic_message(msg, mode, &mut out)?;
    Ok(out)
}

fn encode_buffa_unknown_field(
    uf: &BuffaUnknownField,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    match &uf.data {
        UnknownFieldData::Varint(v) => {
            encode_tag(uf.number, WireType::Varint, out);
            encode_varint(*v, out);
        }
        UnknownFieldData::Fixed64(v) => {
            encode_tag(uf.number, WireType::Fixed64, out);
            out.extend_from_slice(&v.to_le_bytes());
        }
        UnknownFieldData::Fixed32(v) => {
            encode_tag(uf.number, WireType::Fixed32, out);
            out.extend_from_slice(&v.to_le_bytes());
        }
        UnknownFieldData::LengthDelimited(b) => {
            encode_tag(uf.number, WireType::LengthDelimited, out);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b.as_slice());
        }
        UnknownFieldData::Group(_) => {
            return Err(SchemeError::Unsupported("group unknown field".into()));
        }
    }
    Ok(())
}

fn encode_dynamic_buffa09(msg: &DynamicMessage, out: &mut Vec<u8>) -> Result<(), SchemeError> {
    let desc = msg.message_descriptor();
    let mut known: BTreeMap<u32, (&FieldDescriptor, &ReflectValue)> = BTreeMap::new();
    for fd in desc.fields() {
        if let Some(val) = msg.field_by_number(fd.number()) {
            known.insert(fd.number(), (fd, val));
        }
    }
    let mut unknown: BTreeMap<u32, Vec<&BuffaUnknownField>> = BTreeMap::new();
    for uf in msg.unknown_fields().iter() {
        unknown.entry(uf.number).or_default().push(uf);
    }

    let mut all_nums: BTreeSet<u32> = known.keys().copied().collect();
    all_nums.extend(unknown.keys().copied());

    let mut seen_oneofs: BTreeSet<u16> = BTreeSet::new();
    for num in all_nums {
        if let Some(&(fd, val)) = known.get(&num) {
            if let Some(oneof_idx) = fd.oneof_index() {
                let oneof = &desc.oneofs()[oneof_idx as usize];
                if !oneof.is_synthetic() && !seen_oneofs.insert(oneof_idx) {
                    return Err(SchemeError::NonCanonical {
                        offset: out.len(),
                        rule: 6,
                        detail: format!("multiple members set for oneof `{}`", oneof.name()),
                    });
                }
            }
            encode_dynamic_field(fd, val, EncodeMode::Buffa09, out)?;
        }
        if let Some(ufs) = unknown.get(&num) {
            for uf in ufs {
                encode_buffa_unknown_field(uf, out)?;
            }
        }
    }
    Ok(())
}

fn encode_dynamic_message(
    msg: &DynamicMessage,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if mode == EncodeMode::Buffa09 {
        return encode_dynamic_buffa09(msg, out);
    }
    if mode != EncodeMode::Declared
        && let Some(field_number) = msg.unknown_fields().iter().map(|u| u.number).min()
    {
        return Err(SchemeError::UnknownField { field_number });
    }

    let desc = msg.message_descriptor();
    let mut sorted: BTreeMap<u32, (&FieldDescriptor, &ReflectValue)> = BTreeMap::new();
    for fd in desc.fields() {
        if let Some(val) = msg.field_by_number(fd.number()) {
            sorted.insert(fd.number(), (fd, val));
        }
    }

    let mut seen_oneofs: BTreeSet<u16> = BTreeSet::new();
    for (_num, (fd, val)) in sorted {
        if let Some(oneof_idx) = fd.oneof_index() {
            let oneof = &desc.oneofs()[oneof_idx as usize];
            if !oneof.is_synthetic() && !seen_oneofs.insert(oneof_idx) {
                return Err(SchemeError::NonCanonical {
                    offset: out.len(),
                    rule: 6,
                    detail: format!("multiple members set for oneof `{}`", oneof.name()),
                });
            }
        }
        encode_dynamic_field(fd, val, mode, out)?;
    }

    if mode == EncodeMode::Declared {
        for uf in msg.unknown_fields().iter() {
            encode_buffa_unknown_field(uf, out)?;
        }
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
            EncodeMode::Canonical
            | EncodeMode::Declared
            | EncodeMode::Exact
            | EncodeMode::Buffa09 => v.to_bits() == 0,
        },
        ReflectValue::F64(v) => match mode {
            EncodeMode::CosmosAdr027 => *v == 0.0,
            EncodeMode::Canonical
            | EncodeMode::Declared
            | EncodeMode::Exact
            | EncodeMode::Buffa09 => v.to_bits() == 0,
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
    match field.kind() {
        FieldKind::Map { key, value } => {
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
            encode_dynamic_map(field.number(), key, value, entries, mode, out)
        }
        FieldKind::List(elem_kind) => {
            let ReflectValue::List(items) = val else {
                return Err(SchemeError::MalformedWire(format!(
                    "expected list value for field {}",
                    field.number()
                )));
            };
            encode_dynamic_list(field, elem_kind, items, mode, out)
        }
        FieldKind::Singular(sk) => {
            if !field_has_explicit_presence(field) && reflect_is_default(val, mode) {
                return Ok(());
            }
            encode_dynamic_singular(field.number(), sk, val, mode, out)
        }
    }
}

fn encode_dynamic_list(
    field: &FieldDescriptor,
    elem_kind: SingularKind,
    items: &[ReflectValue],
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if items.is_empty() {
        return Ok(());
    }
    let packable = is_packable_singular(elem_kind);
    let should_pack = if matches!(mode, EncodeMode::Buffa09 | EncodeMode::Declared) {
        field.is_packed() && packable
    } else {
        packable
    };
    if should_pack {
        let mut packed = Vec::new();
        for item in items {
            write_reflect_scalar(elem_kind, item, &mut packed)?;
        }
        encode_tag(field.number(), WireType::LengthDelimited, out);
        encode_varint(packed.len() as u64, out);
        out.extend_from_slice(&packed);
    } else {
        for item in items {
            encode_dynamic_singular(field.number(), elem_kind, item, mode, out)?;
        }
    }
    Ok(())
}

fn encode_dynamic_map(
    field_number: u32,
    key_scalar: ScalarType,
    val_kind: SingularKind,
    entries: &MapValue,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut sorted_entries: Vec<(&ReflectMapKey, &ReflectValue)> = entries.iter().collect();
    sorted_entries.sort_by_key(|(a, _)| *a);

    let key_kind = SingularKind::Scalar(key_scalar);
    for (k, v) in sorted_entries {
        let mut entry_buf = Vec::new();
        let key_val = reflect_map_key_to_value(k);
        encode_dynamic_singular(1, key_kind, &key_val, mode, &mut entry_buf)?;
        encode_dynamic_singular(2, val_kind, v, mode, &mut entry_buf)?;
        encode_tag(field_number, WireType::LengthDelimited, out);
        encode_varint(entry_buf.len() as u64, out);
        out.extend_from_slice(&entry_buf);
    }
    Ok(())
}

fn encode_dynamic_singular(
    field_number: u32,
    kind: SingularKind,
    val: &ReflectValue,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    match (kind, val) {
        (SingularKind::Message(_), ReflectValue::Message(sub)) => {
            let mut sub_buf = Vec::new();
            encode_dynamic_message(sub, mode, &mut sub_buf)?;
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(sub_buf.len() as u64, out);
            out.extend_from_slice(&sub_buf);
            Ok(())
        }
        (SingularKind::Scalar(ScalarType::String), ReflectValue::String(s)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        (SingularKind::Scalar(ScalarType::Bytes), ReflectValue::Bytes(b)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b.as_slice());
            Ok(())
        }
        _ => {
            encode_tag(field_number, wire_type_for_singular(kind), out);
            write_reflect_scalar(kind, val, out)
        }
    }
}

fn write_reflect_scalar(
    kind: SingularKind,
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
    pool: &DescriptorPool,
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

    if matches!(mode, EncodeMode::Canonical | EncodeMode::CosmosAdr027)
        && let Some(u) = node.unknown().first()
    {
        return Err(SchemeError::UnknownField {
            field_number: u.field_number,
        });
    }

    if mode == EncodeMode::Buffa09 {
        return encode_proto_node_buffa09(pool, desc, node, out);
    }

    let mut seen_oneofs: BTreeSet<u16> = BTreeSet::new();
    for (&field_number, value) in node.fields() {
        let Some(field) = desc.field(field_number) else {
            return Err(SchemeError::UnknownField { field_number });
        };

        if mode != EncodeMode::Exact
            && let Some(oneof_idx) = field.oneof_index()
        {
            let oneof = &desc.oneofs()[oneof_idx as usize];
            if !oneof.is_synthetic() && !seen_oneofs.insert(oneof_idx) {
                return Err(SchemeError::NonCanonical {
                    offset: out.len(),
                    rule: 6,
                    detail: format!("multiple members set for oneof `{}`", oneof.name()),
                });
            }
        }

        encode_proto_field(pool, field, value, mode, out)?;
    }

    if matches!(mode, EncodeMode::Exact | EncodeMode::Declared) {
        encode_unknown_fields(node.unknown(), out);
    }

    Ok(())
}

/// Encode `ProtoNode` matching `buffa` `0.9.x` encoding rules byte-for-byte
/// (ascending field numbers interleaving known and unknown fields, `field.is_packed()` check,
/// `+0.0` (`to_bits() == 0`) default omission while preserving `-0.0`, sorted map keys).
fn encode_proto_node_buffa09(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    let mut unknown_by_num: BTreeMap<u32, Vec<&UnknownField>> = BTreeMap::new();
    for u in node.unknown() {
        unknown_by_num.entry(u.field_number).or_default().push(u);
    }

    let mut all_nums: BTreeSet<u32> = node.fields().keys().copied().collect();
    all_nums.extend(unknown_by_num.keys().copied());

    let mut seen_oneofs: BTreeSet<u16> = BTreeSet::new();
    for num in all_nums {
        if let Some(value) = node.fields().get(&num) {
            let Some(field) = desc.field(num) else {
                return Err(SchemeError::UnknownField { field_number: num });
            };
            if let Some(oneof_idx) = field.oneof_index() {
                let oneof = &desc.oneofs()[oneof_idx as usize];
                if !oneof.is_synthetic() && !seen_oneofs.insert(oneof_idx) {
                    return Err(SchemeError::NonCanonical {
                        offset: out.len(),
                        rule: 6,
                        detail: format!("multiple members set for oneof `{}`", oneof.name()),
                    });
                }
            }
            encode_proto_field(pool, field, value, EncodeMode::Buffa09, out)?;
        }
        if let Some(unks) = unknown_by_num.get(&num) {
            for u in unks {
                encode_tag(u.field_number, u.wire_type, out);
                if u.wire_type == WireType::LengthDelimited {
                    encode_varint(u.raw_bytes.len() as u64, out);
                }
                out.extend_from_slice(&u.raw_bytes);
            }
        }
    }
    Ok(())
}

fn encode_proto_field(
    pool: &DescriptorPool,
    field: &FieldDescriptor,
    value: &FieldValue,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    // A hidden value (a stub) has no protobuf form: materializing leaves it out,
    // so a list with stubbed elements re-indexes from 0 and a map loses the stubbed entries
    //. The bytes then stand for what was kept, not for the original message.
    if let FieldValue::Stub(_) = value {
        return Ok(());
    }
    let is_stub = |v: &FieldValue| matches!(v, FieldValue::Stub(_));
    match field.kind() {
        FieldKind::Map {
            key: key_scalar,
            value: val_kind,
        } => {
            if mode == EncodeMode::CosmosAdr027 {
                return Err(SchemeError::Unsupported(
                    "Cosmos ADR-027 rejects map fields".into(),
                ));
            }
            let owned_entries;
            let entries: &BTreeMap<MapKey, FieldValue> = match value {
                FieldValue::Map(entries) => entries.as_ref(),
                FieldValue::MerkleMap(mm) => {
                    owned_entries = mm.collect_entries_checked().map_err(|_| {
                        SchemeError::Unsupported("cannot encode cold map without hydration".into())
                    })?;
                    &owned_entries
                }
                _ => {
                    return Err(SchemeError::MalformedWire(format!(
                        "expected map value for field {}",
                        field.number()
                    )));
                }
            };
            if entries.is_empty() {
                return Ok(());
            }
            let key_kind = SingularKind::Scalar(key_scalar);
            for (k, v) in entries.iter().filter(|(_, v)| !is_stub(v)) {
                let mut entry_buf = Vec::new();
                let key_fv = map_key_to_field_value(k, key_scalar)?;
                encode_proto_singular(pool, 1, key_kind, &key_fv, mode, &mut entry_buf)?;
                encode_proto_singular(pool, 2, val_kind, v, mode, &mut entry_buf)?;
                encode_tag(field.number(), WireType::LengthDelimited, out);
                encode_varint(entry_buf.len() as u64, out);
                out.extend_from_slice(&entry_buf);
            }
            Ok(())
        }
        FieldKind::List(elem_kind) => {
            let FieldValue::Repeated(all_items) = value else {
                return Err(SchemeError::MalformedWire(format!(
                    "expected repeated value for field {}",
                    field.number()
                )));
            };
            let items: Vec<&FieldValue> = all_items.iter().filter(|v| !is_stub(v)).collect();
            if items.is_empty() {
                return Ok(());
            }
            let packable = is_packable_singular(elem_kind);
            let should_pack = if matches!(mode, EncodeMode::Buffa09 | EncodeMode::Declared) {
                field.is_packed() && packable
            } else {
                packable
            };
            if should_pack {
                let mut packed = Vec::new();
                for item in items.iter() {
                    let FieldValue::Scalar(s) = item else {
                        return Err(SchemeError::MalformedWire(format!(
                            "expected scalar element in packed field {}",
                            field.number()
                        )));
                    };
                    write_scalar_payload(elem_kind, *s, &mut packed)?;
                }
                encode_tag(field.number(), WireType::LengthDelimited, out);
                encode_varint(packed.len() as u64, out);
                out.extend_from_slice(&packed);
            } else {
                for item in items.iter() {
                    encode_proto_singular(pool, field.number(), elem_kind, item, mode, out)?;
                }
            }
            Ok(())
        }
        FieldKind::Singular(sk) => {
            if !field_has_explicit_presence(field) {
                let is_default = match mode {
                    EncodeMode::CosmosAdr027 => match value {
                        FieldValue::Scalar(s) => is_cosmos_default_scalar(s),
                        other => is_canonical_default_value(other),
                    },
                    EncodeMode::Canonical
                    | EncodeMode::Declared
                    | EncodeMode::Exact
                    | EncodeMode::Buffa09 => is_canonical_default_value(value),
                };
                if is_default {
                    return Ok(());
                }
            }
            encode_proto_singular(pool, field.number(), sk, value, mode, out)
        }
    }
}

fn encode_proto_singular(
    pool: &DescriptorPool,
    field_number: u32,
    kind: SingularKind,
    value: &FieldValue,
    mode: EncodeMode,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    match (kind, value) {
        (SingularKind::Message(sub_idx), FieldValue::Message(NodeRef::Hot(child))) => {
            let mut sub_buf = Vec::new();
            encode_proto_node(pool, pool.message(sub_idx), child, mode, &mut sub_buf)?;
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(sub_buf.len() as u64, out);
            out.extend_from_slice(&sub_buf);
            Ok(())
        }
        (SingularKind::Message(_), FieldValue::Message(NodeRef::Cold(_)))
        | (SingularKind::Scalar(ScalarType::Bytes), FieldValue::ColdBytes(_))
        | (SingularKind::Scalar(ScalarType::String), FieldValue::ColdString(_)) => {
            Err(SchemeError::Unsupported(
                "cannot encode cold node or cold bytes without hydration".into(),
            ))
        }
        (SingularKind::Scalar(ScalarType::String), FieldValue::String(s)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        (SingularKind::Scalar(ScalarType::Bytes), FieldValue::Bytes(b)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b);
            Ok(())
        }
        (_, FieldValue::Scalar(s)) => {
            encode_tag(field_number, wire_type_for_singular(kind), out);
            write_scalar_payload(kind, *s, out)
        }
        _ => Err(SchemeError::MalformedWire(format!(
            "value {value:?} does not match field {field_number} kind {kind:?}"
        ))),
    }
}

fn map_key_to_field_value(key: &MapKey, kind: ScalarType) -> Result<FieldValue, SchemeError> {
    match (kind, key) {
        (ScalarType::Bool, MapKey::Bool(b)) => Ok(FieldValue::Scalar(Scalar::Bool(*b))),
        (ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32, MapKey::Int(i)) => {
            let v = i32::try_from(*i).map_err(|_| {
                SchemeError::MalformedWire(format!("i32 map key out of range: {i}"))
            })?;
            Ok(FieldValue::Scalar(Scalar::Int32(v)))
        }
        (ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64, MapKey::Int(i)) => {
            Ok(FieldValue::Scalar(Scalar::Int64(*i)))
        }
        (ScalarType::Uint32 | ScalarType::Fixed32, MapKey::Uint(u)) => {
            let v = u32::try_from(*u).map_err(|_| {
                SchemeError::MalformedWire(format!("u32 map key out of range: {u}"))
            })?;
            Ok(FieldValue::Scalar(Scalar::Uint32(v)))
        }
        (ScalarType::Uint64 | ScalarType::Fixed64, MapKey::Uint(u)) => {
            Ok(FieldValue::Scalar(Scalar::Uint64(*u)))
        }
        (ScalarType::String, MapKey::String(s)) => Ok(FieldValue::string(s)),
        _ => Err(SchemeError::MalformedWire(format!(
            "map key {key:?} does not match key kind {kind:?}"
        ))),
    }
}

fn write_scalar_payload(
    kind: SingularKind,
    scalar: Scalar,
    out: &mut Vec<u8>,
) -> Result<(), SchemeError> {
    match (kind, scalar) {
        (SingularKind::Scalar(ScalarType::Bool), Scalar::Bool(b)) => {
            encode_varint(u64::from(b), out)
        }
        (SingularKind::Scalar(ScalarType::Int32), Scalar::Int32(v)) => {
            encode_varint(v as i64 as u64, out)
        }
        (SingularKind::Scalar(ScalarType::Int64), Scalar::Int64(v)) => encode_varint(v as u64, out),
        (SingularKind::Scalar(ScalarType::Uint32), Scalar::Uint32(v)) => {
            encode_varint(u64::from(v), out)
        }
        (SingularKind::Scalar(ScalarType::Uint64), Scalar::Uint64(v)) => encode_varint(v, out),
        (SingularKind::Scalar(ScalarType::Sint32), Scalar::Int32(v)) => {
            encode_varint(u64::from(zigzag32(v)), out)
        }
        (SingularKind::Scalar(ScalarType::Sint64), Scalar::Int64(v)) => {
            encode_varint(zigzag64(v), out)
        }
        (SingularKind::Enum(_), Scalar::Enum(v)) => encode_varint(v as i64 as u64, out),
        (SingularKind::Scalar(ScalarType::Fixed64), Scalar::Uint64(v)) => {
            out.extend_from_slice(&v.to_le_bytes())
        }
        (SingularKind::Scalar(ScalarType::Sfixed64), Scalar::Int64(v)) => {
            out.extend_from_slice(&v.to_le_bytes())
        }
        (SingularKind::Scalar(ScalarType::Double), Scalar::Double(v)) => {
            out.extend_from_slice(&v.to_bits().to_le_bytes())
        }
        (SingularKind::Scalar(ScalarType::Fixed32), Scalar::Uint32(v)) => {
            out.extend_from_slice(&v.to_le_bytes())
        }
        (SingularKind::Scalar(ScalarType::Sfixed32), Scalar::Int32(v)) => {
            out.extend_from_slice(&v.to_le_bytes())
        }
        (SingularKind::Scalar(ScalarType::Float), Scalar::Float(v)) => {
            out.extend_from_slice(&v.to_bits().to_le_bytes())
        }
        _ => {
            return Err(SchemeError::MalformedWire(format!(
                "scalar {scalar:?} does not match field kind {kind:?}"
            )));
        }
    }
    Ok(())
}
