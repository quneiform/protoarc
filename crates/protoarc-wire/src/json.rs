// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict RFC 8259 typed ProtoJSON decoding/encoding and `MultiRepArc` subtree slice reuse.
//!
//! - Zero external JSON dependencies (`#![forbid(unsafe_code)]`).
//! - Refuses duplicate object keys, trailing commas, leading zeros, unescaped control bytes,
//!   malformed UTF-16 surrogates, invalid UTF-8, nesting > 64, and trailing tokens.
//! - Matches `CanonicalScheme` / `ExactScheme` structural identity: identical Protobuf messages
//!   decoded from ProtoJSON, Protobuf binary wire, DER, or C layouts hash to the exact same
//!   canonical `TreeHash` (`crep`).
//! - [`from_json_multirep`] slices the incoming [`Bytes`] buffer in O(1) (zero heap copy) to
//!   attach [`RepId::JsonRaw`] to every nested message subtree, and [`to_json_multirep`] splices
//!   untouched subtree JSON slices verbatim after copy-on-write [`MultiRepArc::fork_multirep`]
//!   mutations.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::sync::Arc;

use buffa::editions::FieldPresence;
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, FieldDescriptor, FieldKind, MessageDescriptor, ScalarType,
    SingularKind,
};
use bytes::Bytes;
use protoarc_rule::{
    FieldPath, HasherAlg, MapKey, PathStep, RedactionMode, Scalar, Sha256Alg, TreeHash,
};
use protoarc_tree::{
    CrepId, CrepKind, FieldValue, JsonRepParams, MultiRepArc, NodeRef, ProtoArc, ProtoNode,
    RepArena, RepChildKey, RepId, RepNode, RepNodeBuilder,
};
use thiserror::Error;

use crate::any::strip_type_url_prefix;
use crate::reflect::dynamic_to_proto_node;
use crate::scheme::{CanonicalScheme, EncodingScheme, SchemeError};
use crate::wire::from_wire;

/// Maximum JSON nesting depth before refusal.
pub const MAX_JSON_DEPTH: usize = 64;

/// Errors returned by ProtoJSON parsing, decoding, encoding, or JSON Schema generation.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JsonError {
    #[error("JSON syntax error at byte {offset}: {detail}")]
    Syntax { offset: usize, detail: String },
    #[error("JSON input is not valid UTF-8")]
    InvalidUtf8,
    #[error("duplicate JSON object key `{key}` at byte {offset}")]
    DuplicateKey { offset: usize, key: String },
    #[error("unknown JSON field `{field}` on message `{message}`")]
    UnknownField { message: String, field: String },
    #[error("type mismatch on `{message}.{field}`: {detail}")]
    TypeMismatch {
        message: String,
        field: String,
        detail: String,
    },
    #[error("multiple arms set for real oneof `{oneof}` on `{message}`")]
    OneofConflict { message: String, oneof: String },
    #[error("invalid base64 in `{message}.{field}`: {detail}")]
    InvalidBase64 {
        message: String,
        field: String,
        detail: String,
    },
    #[error("cold subtree encountered at `{path}` while encoding JSON")]
    ColdNode { path: String },
    #[error("redaction stub encountered at `{path}` while encoding JSON")]
    RedactedStub { path: String },
    #[error("tree error: {0}")]
    Tree(String),
}

// ---------------------------------------------------------------------------
// Untyped RFC 8259 JSON Value & Span-Preserving Parser
// ---------------------------------------------------------------------------

/// Owned RFC 8259 JSON value preserving exact numeric tokens (`Number(String)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_number_str(&self) -> Option<&str> {
        match self {
            Self::Number(n) => Some(n.as_str()),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }
}

/// Span-annotated JSON node used internally to slice nested message `Bytes` in O(1).
#[derive(Clone, Debug)]
struct SpanJson {
    span: Range<usize>,
    kind: SpanJsonKind,
}

#[derive(Clone, Debug)]
enum SpanJsonKind {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<SpanJson>),
    Object(Vec<(String, SpanJson)>),
}

impl SpanJson {
    fn into_value(self) -> JsonValue {
        match self.kind {
            SpanJsonKind::Null => JsonValue::Null,
            SpanJsonKind::Bool(b) => JsonValue::Bool(b),
            SpanJsonKind::Number(n) => JsonValue::Number(n),
            SpanJsonKind::String(s) => JsonValue::String(s),
            SpanJsonKind::Array(items) => {
                JsonValue::Array(items.into_iter().map(SpanJson::into_value).collect())
            }
            SpanJsonKind::Object(entries) => JsonValue::Object(
                entries
                    .into_iter()
                    .map(|(k, v)| (k, v.into_value()))
                    .collect(),
            ),
        }
    }
}

/// Parse strict RFC 8259 UTF-8 JSON into a [`JsonValue`].
pub fn parse_json_value(bytes: &[u8]) -> Result<JsonValue, JsonError> {
    parse_span_json(bytes).map(SpanJson::into_value)
}

/// Return the exact raw byte [`Range`] of a nested JSON object member addressed by `key_path`
/// inside `bytes` without re-encoding or normalizing whitespace/key order.
///
/// Returns `None` if `bytes` is invalid JSON or any step along `key_path` is missing or not a
/// JSON object.
pub fn json_object_member_span(bytes: &[u8], key_path: &[&str]) -> Option<Range<usize>> {
    let mut cur = parse_span_json(bytes).ok()?;
    for &key in key_path {
        let SpanJsonKind::Object(entries) = cur.kind else {
            return None;
        };
        cur = entries
            .into_iter()
            .find_map(|(k, v)| (k == key).then_some(v))?;
    }
    Some(cur.span)
}

/// Encode a [`JsonValue`] into deterministic compact UTF-8 JSON (sorted object keys).
pub fn encode_json_value(val: &JsonValue) -> String {
    let mut out = String::new();
    write_json_value(&mut out, val);
    out
}

/// Write a [`JsonValue`] into `out` as deterministic compact UTF-8 JSON.
pub fn write_json_value(out: &mut String, val: &JsonValue) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(n) => out.push_str(n),
        JsonValue::String(s) => write_json_string(out, s),
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_value(out, item);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(out, k);
                out.push(':');
                write_json_value(out, v);
            }
            out.push('}');
        }
    }
}

/// Write a JSON-escaped string literal (including surrounding quotes) into `out`.
pub fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn parse_span_json(bytes: &[u8]) -> Result<SpanJson, JsonError> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(JsonError::InvalidUtf8);
    }
    let mut parser = JsonParser { bytes, pos: 0 };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::Syntax {
            offset: parser.pos,
            detail: "trailing tokens after JSON value".into(),
        });
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<SpanJson, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::Syntax {
                offset: self.pos,
                detail: "JSON nesting exceeds maximum depth".into(),
            });
        }
        self.skip_ws();
        let start = self.pos;
        let Some(b) = self.peek() else {
            return Err(JsonError::Syntax {
                offset: start,
                detail: "unexpected end of input".into(),
            });
        };
        let kind = match b {
            b'n' => {
                self.expect_literal(b"null")?;
                SpanJsonKind::Null
            }
            b't' => {
                self.expect_literal(b"true")?;
                SpanJsonKind::Bool(true)
            }
            b'f' => {
                self.expect_literal(b"false")?;
                SpanJsonKind::Bool(false)
            }
            b'"' => SpanJsonKind::String(self.parse_string()?),
            b'[' => SpanJsonKind::Array(self.parse_array(depth + 1)?),
            b'{' => SpanJsonKind::Object(self.parse_object(depth + 1)?),
            b'-' | b'0'..=b'9' => SpanJsonKind::Number(self.parse_number()?),
            _ => {
                return Err(JsonError::Syntax {
                    offset: start,
                    detail: format!("unexpected byte 0x{b:02x}"),
                });
            }
        };
        Ok(SpanJson {
            span: start..self.pos,
            kind,
        })
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), JsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(JsonError::Syntax {
                offset: self.pos,
                detail: format!("expected `{}`", String::from_utf8_lossy(lit)),
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(JsonError::Syntax {
                offset: start,
                detail: "expected '\"'".into(),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc_pos = self.pos;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(JsonError::Syntax {
                            offset: esc_pos,
                            detail: "unterminated escape sequence".into(),
                        });
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: must be followed by \uXXXX low surrogate.
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(JsonError::Syntax {
                                        offset: self.pos,
                                        detail: "unpaired high UTF-16 surrogate".into(),
                                    });
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(JsonError::Syntax {
                                        offset: self.pos,
                                        detail: "invalid low UTF-16 surrogate".into(),
                                    });
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp).ok_or_else(|| JsonError::Syntax {
                                    offset: self.pos,
                                    detail: "invalid unicode scalar".into(),
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(JsonError::Syntax {
                                    offset: self.pos,
                                    detail: "unpaired low UTF-16 surrogate".into(),
                                });
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    JsonError::Syntax {
                                        offset: self.pos,
                                        detail: "invalid unicode scalar".into(),
                                    }
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(JsonError::Syntax {
                                offset: esc_pos,
                                detail: format!("invalid escape `\\{}`", esc as char),
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(JsonError::Syntax {
                        offset: self.pos,
                        detail: "unescaped control character in string".into(),
                    });
                }
                _ => {
                    // Valid UTF-8 checked up front; scan maximal unescaped chunk.
                    let chunk_start = self.pos;
                    self.pos += 1;
                    while self.pos < self.bytes.len() {
                        let c = self.bytes[self.pos];
                        if c == b'"' || c == b'\\' || c < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[chunk_start..self.pos])
                        .map_err(|_| JsonError::InvalidUtf8)?;
                    out.push_str(slice);
                }
            }
        }
        Err(JsonError::Syntax {
            offset: start,
            detail: "unterminated JSON string".into(),
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let start = self.pos;
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::Syntax {
                offset: start,
                detail: "truncated \\uXXXX escape".into(),
            });
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| JsonError::InvalidUtf8)?;
        let val = u16::from_str_radix(s, 16).map_err(|_| JsonError::Syntax {
            offset: start,
            detail: format!("invalid hex escape `{s}`"),
        })?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<String, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::Syntax {
                        offset: self.pos,
                        detail: "leading zero in JSON number".into(),
                    });
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(JsonError::Syntax {
                    offset: self.pos,
                    detail: "invalid JSON number".into(),
                });
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::Syntax {
                    offset: self.pos,
                    detail: "expected digit after decimal point".into(),
                });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::Syntax {
                    offset: self.pos,
                    detail: "expected digit in exponent".into(),
                });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(std::str::from_utf8(&self.bytes[start..self.pos])
            .expect("ASCII number")
            .to_owned())
    }

    fn parse_array(&mut self, depth: usize) -> Result<Vec<SpanJson>, JsonError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        return Err(JsonError::Syntax {
                            offset: self.pos,
                            detail: "trailing comma in JSON array".into(),
                        });
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(items);
                }
                _ => {
                    return Err(JsonError::Syntax {
                        offset: self.pos,
                        detail: "expected `,` or `]` in JSON array".into(),
                    });
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Vec<(String, SpanJson)>, JsonError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        let mut seen = std::collections::HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(entries);
        }
        loop {
            self.skip_ws();
            let key_offset = self.pos;
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(JsonError::DuplicateKey {
                    offset: key_offset,
                    key,
                });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::Syntax {
                    offset: self.pos,
                    detail: "expected `:` after JSON object key".into(),
                });
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return Err(JsonError::Syntax {
                            offset: self.pos,
                            detail: "trailing comma in JSON object".into(),
                        });
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(entries);
                }
                _ => {
                    return Err(JsonError::Syntax {
                        offset: self.pos,
                        detail: "expected `,` or `}` in JSON object".into(),
                    });
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Options and MultiRep Emission Statistics
// ---------------------------------------------------------------------------

/// Options governing descriptor-guided ProtoJSON decoding.
#[derive(Clone, Debug, Default)]
pub struct JsonDecodeOptions {
    /// Ignore JSON object fields not declared in the target `MessageDescriptor` (default: `false`,
    /// fail closed).
    pub ignore_unknown_fields: bool,
    /// Optional shared [`RepArena`] populated with `(crep, RepId::JsonRaw)` for every decoded
    /// message subtree.
    pub arena: Option<Arc<RepArena>>,
}

impl JsonDecodeOptions {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn ignore_unknown_fields(mut self, ignore: bool) -> Self {
        self.ignore_unknown_fields = ignore;
        self
    }

    #[must_use]
    pub fn with_arena(mut self, arena: Arc<RepArena>) -> Self {
        self.arena = Some(arena);
        self
    }
}

/// Compute a deterministic, cycle-safe SHA-256 schema fingerprint for `desc`.
///
/// Commits to `desc.full_name()`, oneof declarations, and every field's number, `.proto` name,
/// ProtoJSON `json_name`, presence semantics, oneof membership, scalar/enum/message kind, and
/// nested message schemas. Used as `schema_digest` in [`CrepKind::ProtoMessage`] so distinct
/// schemas or incompatible schema revisions with identical structural `TreeHash`es stay strictly
/// isolated in [`RepArena`].
pub fn schema_fingerprint(pool: &DescriptorPool, desc: &MessageDescriptor) -> TreeHash {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"protoarc-schema-fp/v1\0");
    let mut visiting = Vec::new();
    hash_message_schema_into(pool, desc, &mut visiting, &mut buf);
    Sha256Alg::new().hash_parts(&[&buf])
}

fn cached_schema_fingerprint<'a>(
    pool: &'a DescriptorPool,
    desc: &'a MessageDescriptor,
    cache: &mut HashMap<&'a str, TreeHash>,
) -> TreeHash {
    let name = desc.full_name();
    if let Some(&fp) = cache.get(name) {
        return fp;
    }
    let fp = schema_fingerprint(pool, desc);
    cache.insert(name, fp);
    fp
}

fn push_fp_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn scalar_type_tag(st: ScalarType) -> u8 {
    match st {
        ScalarType::Double => 1,
        ScalarType::Float => 2,
        ScalarType::Int64 => 3,
        ScalarType::Uint64 => 4,
        ScalarType::Int32 => 5,
        ScalarType::Fixed64 => 6,
        ScalarType::Fixed32 => 7,
        ScalarType::Bool => 8,
        ScalarType::String => 9,
        ScalarType::Bytes => 10,
        ScalarType::Uint32 => 11,
        ScalarType::Sfixed32 => 12,
        ScalarType::Sfixed64 => 13,
        ScalarType::Sint32 => 14,
        ScalarType::Sint64 => 15,
    }
}

fn hash_singular_kind_into<'a>(
    pool: &'a DescriptorPool,
    kind: SingularKind,
    visiting: &mut Vec<&'a str>,
    buf: &mut Vec<u8>,
) {
    match kind {
        SingularKind::Scalar(st) => {
            buf.push(1);
            buf.push(scalar_type_tag(st));
        }
        SingularKind::Enum(eidx) => {
            buf.push(2);
            let edesc = pool.enumeration(eidx);
            push_fp_str(buf, edesc.full_name());
            let mut vals: Vec<(i32, &str)> = edesc
                .values()
                .iter()
                .map(|v| (v.number(), v.name()))
                .collect();
            vals.sort_unstable();
            buf.extend_from_slice(&(vals.len() as u32).to_be_bytes());
            for (num, name) in vals {
                buf.extend_from_slice(&num.to_be_bytes());
                push_fp_str(buf, name);
            }
        }
        SingularKind::Message(midx) => {
            buf.push(3);
            let child = pool.message(midx);
            hash_message_schema_into(pool, child, visiting, buf);
        }
    }
}

fn hash_message_schema_into<'a>(
    pool: &'a DescriptorPool,
    desc: &'a MessageDescriptor,
    visiting: &mut Vec<&'a str>,
    buf: &mut Vec<u8>,
) {
    let full = desc.full_name();
    push_fp_str(buf, full);
    if let Some(pos) = visiting.iter().position(|&n| n == full) {
        buf.push(0xFE);
        buf.extend_from_slice(&(pos as u32).to_be_bytes());
        return;
    }
    buf.push(0x01);
    visiting.push(full);

    let oneofs = desc.oneofs();
    buf.extend_from_slice(&(oneofs.len() as u32).to_be_bytes());
    for o in oneofs {
        push_fp_str(buf, o.name());
        buf.push(u8::from(o.is_synthetic()));
    }

    let mut fields: Vec<&FieldDescriptor> = desc.fields().iter().collect();
    fields.sort_by_key(|f| f.number());
    buf.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    for fd in fields {
        buf.extend_from_slice(&fd.number().to_be_bytes());
        push_fp_str(buf, fd.name());
        push_fp_str(buf, fd.json_name());
        buf.push(match fd.presence() {
            FieldPresence::Implicit => 0,
            FieldPresence::Explicit => 1,
            FieldPresence::LegacyRequired => 2,
            _ => 3,
        });
        match fd.oneof_index() {
            None => buf.push(0),
            Some(oi) => {
                buf.push(1);
                buf.extend_from_slice(&oi.to_be_bytes());
            }
        }
        match fd.kind() {
            FieldKind::Singular(sk) => {
                buf.push(1);
                hash_singular_kind_into(pool, sk, visiting, buf);
            }
            FieldKind::List(sk) => {
                buf.push(2);
                hash_singular_kind_into(pool, sk, visiting, buf);
            }
            FieldKind::Map { key, value } => {
                buf.push(3);
                buf.push(scalar_type_tag(key));
                hash_singular_kind_into(pool, value, visiting, buf);
            }
        }
    }

    visiting.pop();
}

/// Strategy for reusing resident JSON byte slices in [`to_json_multirep`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JsonReuseMode {
    /// Never reuse cached slices; always traverse and encode every field.
    None,
    /// Reuse only exact-parameterized slices (`RepId::ProtoJson(opts.rep_params())` for typed
    /// ProtoJSON, `RepId::JsonCanonical` for schemaless `CrepKind::JsonValue`). Guarantees
    /// byte-for-byte identity with fresh encoding across every option combination.
    #[default]
    CanonicalOnly,
    /// Reuse exact-parameterized slices first, falling back to untouched [`RepId::JsonRaw`] slices
    /// when encoding with default ProtoJSON parameters (or schemaless JSON) for maximum zero-copy
    /// splicing speed across COW forks. Non-default parameters (`use_proto_names = true` or
    /// `emit_int64_as_strings = false`) never fall back to raw source slices.
    CanonicalOrRaw,
}

/// Options governing descriptor-guided ProtoJSON encoding.
#[derive(Clone, Debug)]
pub struct JsonEncodeOptions {
    /// Use original `.proto` snake_case field names instead of ProtoJSON lowerCamelCase `json_name`
    /// (default: `false`).
    pub use_proto_names: bool,
    /// Emit 64-bit integers (`int64`, `uint64`, `sint64`, `fixed64`, `sfixed64`) as quoted strings
    /// per the official ProtoJSON spec (default: `true`). Set `false` for JS/MCP number emission.
    pub emit_int64_as_strings: bool,
    /// Subtree slice reuse strategy for [`to_json_multirep`] (default: `CanonicalOnly`).
    pub reuse_mode: JsonReuseMode,
    /// When `true` and an arena is attached to a [`MultiRepArc`], newly encoded canonical subtree
    /// slices are stored into the arena under [`RepId::ProtoJson`] keyed by [`Self::rep_params`].
    pub cache_canonical_in_arena: bool,
}

impl Default for JsonEncodeOptions {
    fn default() -> Self {
        Self {
            use_proto_names: false,
            emit_int64_as_strings: true,
            reuse_mode: JsonReuseMode::CanonicalOnly,
            cache_canonical_in_arena: true,
        }
    }
}

impl JsonEncodeOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the exact [`JsonRepParams`] representation parameters for these encode options.
    pub const fn rep_params(&self) -> JsonRepParams {
        JsonRepParams {
            use_proto_names: self.use_proto_names,
            emit_int64_as_strings: self.emit_int64_as_strings,
        }
    }

    #[must_use]
    pub fn use_proto_names(mut self, enable: bool) -> Self {
        self.use_proto_names = enable;
        self
    }

    #[must_use]
    pub fn emit_int64_as_strings(mut self, enable: bool) -> Self {
        self.emit_int64_as_strings = enable;
        self
    }

    #[must_use]
    pub fn reuse_mode(mut self, mode: JsonReuseMode) -> Self {
        self.reuse_mode = mode;
        self
    }

    #[must_use]
    pub fn cache_canonical_in_arena(mut self, enable: bool) -> Self {
        self.cache_canonical_in_arena = enable;
        self
    }
}

/// Metrics returned by [`to_json_multirep`] showing how many nested message subtrees were spliced
/// verbatim from resident `mrep` bytes versus re-encoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JsonEmitStats {
    pub subtrees_reused: usize,
    pub subtrees_encoded: usize,
    pub bytes_reused: usize,
    pub bytes_encoded: usize,
}

// ---------------------------------------------------------------------------
// Typed ProtoJSON Decoding (`ProtoArc`, `ProtoNode`, `MultiRepArc`)
// ---------------------------------------------------------------------------

/// Decode strict RFC 8259 ProtoJSON bytes into a [`ProtoArc`] under `desc` and `mode`.
pub fn from_json(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    bytes: &[u8],
    mode: RedactionMode,
) -> Result<ProtoArc, JsonError> {
    let node = from_json_node(pool, desc, bytes, mode, &JsonDecodeOptions::default())?;
    Ok(ProtoArc::from_node(Arc::new(node)))
}

/// Decode strict RFC 8259 ProtoJSON bytes into a [`ProtoNode`] using explicit options.
pub fn from_json_node(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    bytes: &[u8],
    mode: RedactionMode,
    opts: &JsonDecodeOptions,
) -> Result<ProtoNode, JsonError> {
    let parsed = parse_span_json(bytes)?;
    let mut fp_cache = HashMap::new();
    let (node, _, _) = decode_message(pool, desc, &parsed, None, mode, opts, &mut fp_cache)?;
    Ok(node)
}

/// Decode strict RFC 8259 ProtoJSON [`Bytes`] into a [`MultiRepArc`] with schema-fingerprinted
/// [`CrepKind::ProtoMessage`], attaching zero-copy [`RepId::JsonRaw`] byte slices
/// (`raw.slice(span)`) to the root and every nested message subtree (including repeated message
/// elements and map message values) in O(N log N) using [`RepNodeBuilder`].
///
/// Any subtree whose input contained unknown fields stripped under `ignore_unknown_fields(true)`
/// omits [`RepId::JsonRaw`] so dropped keys never leak back through `RepArena` splicing.
pub fn from_json_multirep(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    raw: Bytes,
    mode: RedactionMode,
    opts: &JsonDecodeOptions,
) -> Result<MultiRepArc, JsonError> {
    let parsed = parse_span_json(&raw)?;
    let mut fp_cache = HashMap::new();
    let root_fp = cached_schema_fingerprint(pool, desc, &mut fp_cache);
    let (node, rep_node, _) =
        decode_message(pool, desc, &parsed, Some(&raw), mode, opts, &mut fp_cache)?;
    let arc = ProtoArc::from_node(Arc::new(node));
    let crep_kind = CrepKind::proto_message_with_schema(desc.full_name(), root_fp);
    let rep_arc = rep_node.unwrap_or_else(|| Arc::new(RepNode::with_crep_kind(crep_kind.clone())));
    let mut multi = MultiRepArc::with_crep_and_reps(crep_kind, arc, rep_arc);
    if let Some(arena) = &opts.arena {
        multi = multi.with_arena(Arc::clone(arena));
        multi
            .index_into_arena(arena)
            .map_err(|e| JsonError::Tree(e.to_string()))?;
    }
    Ok(multi)
}

fn decode_message<'a>(
    pool: &'a DescriptorPool,
    desc: &'a MessageDescriptor,
    val: &SpanJson,
    raw: Option<&Bytes>,
    mode: RedactionMode,
    opts: &JsonDecodeOptions,
    fp_cache: &mut HashMap<&'a str, TreeHash>,
) -> Result<(ProtoNode, Option<Arc<RepNode>>, bool), JsonError> {
    let mut rep = raw.map(|_| {
        let fp = cached_schema_fingerprint(pool, desc, fp_cache);
        RepNodeBuilder::new(CrepKind::proto_message_with_schema(desc.full_name(), fp))
    });

    if let Some((wkt_node, saw_unknown)) = try_decode_wkt(pool, desc, val, mode, opts, fp_cache)? {
        if !saw_unknown && let (Some(rep_b), Some(buf)) = (rep.as_mut(), raw) {
            rep_b.insert_rep(RepId::JsonRaw, buf.slice(val.span.clone()));
        }
        return Ok((wkt_node, rep.map(RepNodeBuilder::build_arc), saw_unknown));
    }

    let SpanJsonKind::Object(entries) = &val.kind else {
        return Err(JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "<root>".into(),
            detail: "expected JSON object for protobuf message".into(),
        });
    };

    let mut fields: BTreeMap<u32, FieldValue> = BTreeMap::new();
    let mut seen_fields: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut seen_oneofs: HashMap<u16, u32> = HashMap::new();
    let mut saw_unknown = false;

    for (key, entry_val) in entries {
        let Some(fd) = desc.field_by_name(key) else {
            if opts.ignore_unknown_fields {
                saw_unknown = true;
                continue;
            }
            return Err(JsonError::UnknownField {
                message: desc.full_name().to_owned(),
                field: key.clone(),
            });
        };

        // Refuse duplicate fields specified under both snake_case and lowerCamelCase aliases.
        if !seen_fields.insert(fd.number()) {
            return Err(JsonError::DuplicateKey {
                offset: entry_val.span.start,
                key: key.clone(),
            });
        }

        // JSON `null` clears any field except `google.protobuf.Value`.
        if matches!(entry_val.kind, SpanJsonKind::Null) {
            let is_wkt_value = matches!(
                fd.kind(),
                FieldKind::Singular(SingularKind::Message(mi))
                    if pool.message(mi).full_name() == "google.protobuf.Value"
            );
            if !is_wkt_value {
                continue;
            }
        }

        // Real oneof exclusivity check.
        if let Some(oi) = fd
            .oneof_index()
            .filter(|&oi| !desc.oneofs()[oi as usize].is_synthetic())
            && seen_oneofs.insert(oi, fd.number()).is_some()
        {
            return Err(JsonError::OneofConflict {
                message: desc.full_name().to_owned(),
                oneof: desc.oneofs()[oi as usize].name().to_owned(),
            });
        }

        let explicit = field_has_explicit_presence(desc, fd);
        let fnum = fd.number();

        match fd.kind() {
            FieldKind::Singular(sk) => {
                let (fv, child_rep, child_unknown) =
                    decode_singular(pool, desc, fd, sk, entry_val, raw, mode, opts, fp_cache)?;
                saw_unknown |= child_unknown;
                if !explicit && is_default_singular_value(&fv) {
                    continue;
                }
                fields.insert(fnum, fv);
                if let (Some(rep_b), Some(cr)) = (rep.as_mut(), child_rep) {
                    rep_b.insert_child(RepChildKey::Field(fnum), cr);
                }
            }
            FieldKind::List(elem_kind) => {
                let SpanJsonKind::Array(items) = &entry_val.kind else {
                    return Err(JsonError::TypeMismatch {
                        message: desc.full_name().to_owned(),
                        field: fd.name().to_owned(),
                        detail: "expected JSON array for repeated field".into(),
                    });
                };
                if items.is_empty() {
                    continue;
                }
                let mut out = Vec::with_capacity(items.len());
                for (idx, item) in items.iter().enumerate() {
                    let (fv, child_rep, child_unknown) = decode_singular(
                        pool, desc, fd, elem_kind, item, raw, mode, opts, fp_cache,
                    )?;
                    saw_unknown |= child_unknown;
                    out.push(fv);
                    if let (Some(rep_b), Some(cr)) = (rep.as_mut(), child_rep) {
                        rep_b.insert_child(RepChildKey::Index(fnum, idx), cr);
                    }
                }
                fields.insert(fnum, FieldValue::Repeated(Arc::from(out)));
            }
            FieldKind::Map {
                key: key_ty,
                value: val_kind,
            } => {
                let SpanJsonKind::Object(map_entries) = &entry_val.kind else {
                    return Err(JsonError::TypeMismatch {
                        message: desc.full_name().to_owned(),
                        field: fd.name().to_owned(),
                        detail: "expected JSON object for map field".into(),
                    });
                };
                if map_entries.is_empty() {
                    continue;
                }
                let mut map = BTreeMap::new();
                for (mk_str, mv) in map_entries {
                    let mk = parse_map_key(desc, fd, key_ty, mk_str)?;
                    let (fv, child_rep, child_unknown) =
                        decode_singular(pool, desc, fd, val_kind, mv, raw, mode, opts, fp_cache)?;
                    saw_unknown |= child_unknown;
                    if let (Some(rep_b), Some(cr)) = (rep.as_mut(), child_rep) {
                        rep_b.insert_child(RepChildKey::MapKey(fnum, mk.clone()), cr);
                    }
                    map.insert(mk, fv);
                }
                fields.insert(fnum, FieldValue::Map(Arc::new(map)));
            }
        }
    }

    if !saw_unknown && let (Some(rep_b), Some(buf)) = (rep.as_mut(), raw) {
        rep_b.insert_rep(RepId::JsonRaw, buf.slice(val.span.clone()));
    }

    Ok((
        ProtoNode::new(mode, fields, Vec::new()),
        rep.map(RepNodeBuilder::build_arc),
        saw_unknown,
    ))
}

#[allow(clippy::too_many_arguments)]
fn decode_singular<'a>(
    pool: &'a DescriptorPool,
    parent: &MessageDescriptor,
    fd: &FieldDescriptor,
    kind: SingularKind,
    val: &SpanJson,
    raw: Option<&Bytes>,
    mode: RedactionMode,
    opts: &JsonDecodeOptions,
    fp_cache: &mut HashMap<&'a str, TreeHash>,
) -> Result<(FieldValue, Option<Arc<RepNode>>, bool), JsonError> {
    match kind {
        SingularKind::Scalar(st) => {
            let fv = decode_scalar(parent, fd, st, val)?;
            Ok((fv, None, false))
        }
        SingularKind::Enum(eidx) => {
            let edesc = pool.enumeration(eidx);
            let n = match &val.kind {
                SpanJsonKind::String(name) => edesc
                    .values()
                    .iter()
                    .find(|v| v.name() == name)
                    .map(|v| v.number())
                    .ok_or_else(|| JsonError::TypeMismatch {
                        message: parent.full_name().to_owned(),
                        field: fd.name().to_owned(),
                        detail: format!("unknown enum value `{name}` for `{}`", edesc.full_name()),
                    })?,
                SpanJsonKind::Number(num) => parse_i32_token(parent, fd, num)?,
                _ => {
                    return Err(JsonError::TypeMismatch {
                        message: parent.full_name().to_owned(),
                        field: fd.name().to_owned(),
                        detail: "expected enum name string or integer".into(),
                    });
                }
            };
            Ok((FieldValue::Scalar(Scalar::Enum(n)), None, false))
        }
        SingularKind::Message(midx) => {
            let child_desc = pool.message(midx);
            let (child_node, child_rep, child_unknown) =
                decode_message(pool, child_desc, val, raw, mode, opts, fp_cache)?;
            Ok((
                FieldValue::Message(NodeRef::Hot(Arc::new(child_node))),
                child_rep,
                child_unknown,
            ))
        }
    }
}

fn decode_scalar(
    parent: &MessageDescriptor,
    fd: &FieldDescriptor,
    st: ScalarType,
    val: &SpanJson,
) -> Result<FieldValue, JsonError> {
    let err = |detail: &str| JsonError::TypeMismatch {
        message: parent.full_name().to_owned(),
        field: fd.name().to_owned(),
        detail: detail.to_owned(),
    };
    match st {
        ScalarType::Bool => match &val.kind {
            SpanJsonKind::Bool(b) => Ok(FieldValue::Scalar(Scalar::Bool(*b))),
            _ => Err(err("expected JSON boolean")),
        },
        ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32 => {
            let tok = match &val.kind {
                SpanJsonKind::Number(n) | SpanJsonKind::String(n) => n.as_str(),
                _ => return Err(err("expected JSON integer or integer string for int32")),
            };
            Ok(FieldValue::Scalar(Scalar::Int32(parse_i32_token(
                parent, fd, tok,
            )?)))
        }
        ScalarType::Uint32 | ScalarType::Fixed32 => {
            let tok = match &val.kind {
                SpanJsonKind::Number(n) | SpanJsonKind::String(n) => n.as_str(),
                _ => return Err(err("expected JSON integer or integer string for uint32")),
            };
            Ok(FieldValue::Scalar(Scalar::Uint32(parse_u32_token(
                parent, fd, tok,
            )?)))
        }
        ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64 => {
            let tok = match &val.kind {
                SpanJsonKind::Number(n) | SpanJsonKind::String(n) => n.as_str(),
                _ => return Err(err("expected JSON string or integer for int64")),
            };
            Ok(FieldValue::Scalar(Scalar::Int64(parse_i64_token(
                parent, fd, tok,
            )?)))
        }
        ScalarType::Uint64 | ScalarType::Fixed64 => {
            let tok = match &val.kind {
                SpanJsonKind::Number(n) | SpanJsonKind::String(n) => n.as_str(),
                _ => return Err(err("expected JSON string or integer for uint64")),
            };
            Ok(FieldValue::Scalar(Scalar::Uint64(parse_u64_token(
                parent, fd, tok,
            )?)))
        }
        ScalarType::Float => {
            let f = match &val.kind {
                SpanJsonKind::Number(n) => {
                    let parsed = n.parse::<f32>().map_err(|_| err("invalid float"))?;
                    if !parsed.is_finite() {
                        return Err(err("float overflow"));
                    }
                    parsed
                }
                SpanJsonKind::String(s) => match s.as_str() {
                    "NaN" => f32::NAN,
                    "Infinity" => f32::INFINITY,
                    "-Infinity" => f32::NEG_INFINITY,
                    other => {
                        if !is_valid_json_number_syntax(other) {
                            return Err(err("invalid float string"));
                        }
                        let parsed = other
                            .parse::<f32>()
                            .map_err(|_| err("invalid float string"))?;
                        if !parsed.is_finite() {
                            return Err(err("float overflow"));
                        }
                        parsed
                    }
                },
                _ => return Err(err("expected JSON number or float string")),
            };
            Ok(FieldValue::Scalar(Scalar::Float(f)))
        }
        ScalarType::Double => {
            let d = match &val.kind {
                SpanJsonKind::Number(n) => {
                    let parsed = n.parse::<f64>().map_err(|_| err("invalid double"))?;
                    if !parsed.is_finite() {
                        return Err(err("double overflow"));
                    }
                    parsed
                }
                SpanJsonKind::String(s) => match s.as_str() {
                    "NaN" => f64::NAN,
                    "Infinity" => f64::INFINITY,
                    "-Infinity" => f64::NEG_INFINITY,
                    other => {
                        if !is_valid_json_number_syntax(other) {
                            return Err(err("invalid double string"));
                        }
                        let parsed = other
                            .parse::<f64>()
                            .map_err(|_| err("invalid double string"))?;
                        if !parsed.is_finite() {
                            return Err(err("double overflow"));
                        }
                        parsed
                    }
                },
                _ => return Err(err("expected JSON number or double string")),
            };
            Ok(FieldValue::Scalar(Scalar::Double(d)))
        }
        ScalarType::String => match &val.kind {
            SpanJsonKind::String(s) => Ok(FieldValue::String(Arc::from(s.as_str()))),
            _ => Err(err("expected JSON string")),
        },
        ScalarType::Bytes => match &val.kind {
            SpanJsonKind::String(s) => {
                let raw = decode_base64(s).map_err(|detail| JsonError::InvalidBase64 {
                    message: parent.full_name().to_owned(),
                    field: fd.name().to_owned(),
                    detail,
                })?;
                Ok(FieldValue::Bytes(Bytes::from(raw)))
            }
            _ => Err(err("expected base64 JSON string for bytes")),
        },
    }
}

fn parse_map_key(
    parent: &MessageDescriptor,
    fd: &FieldDescriptor,
    key_ty: ScalarType,
    s: &str,
) -> Result<MapKey, JsonError> {
    match key_ty {
        ScalarType::String => Ok(MapKey::String(s.to_owned())),
        ScalarType::Bool => match s {
            "true" => Ok(MapKey::Bool(true)),
            "false" => Ok(MapKey::Bool(false)),
            _ => Err(JsonError::TypeMismatch {
                message: parent.full_name().to_owned(),
                field: fd.name().to_owned(),
                detail: format!("invalid bool map key `{s}`"),
            }),
        },
        ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32 => {
            Ok(MapKey::Int(i64::from(parse_i32_token(parent, fd, s)?)))
        }
        ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64 => {
            Ok(MapKey::Int(parse_i64_token(parent, fd, s)?))
        }
        ScalarType::Uint32 | ScalarType::Fixed32 => {
            Ok(MapKey::Uint(u64::from(parse_u32_token(parent, fd, s)?)))
        }
        ScalarType::Uint64 | ScalarType::Fixed64 => {
            Ok(MapKey::Uint(parse_u64_token(parent, fd, s)?))
        }
        _ => Err(JsonError::TypeMismatch {
            message: parent.full_name().to_owned(),
            field: fd.name().to_owned(),
            detail: "unsupported protobuf map key type".into(),
        }),
    }
}

fn parse_i32_token(
    parent: &MessageDescriptor,
    fd: &FieldDescriptor,
    tok: &str,
) -> Result<i32, JsonError> {
    if is_valid_json_number_syntax(tok)
        && let Ok(canon) = canonicalize_json_number(tok)
        && let Ok(v) = canon.parse::<i32>()
    {
        return Ok(v);
    }
    Err(JsonError::TypeMismatch {
        message: parent.full_name().to_owned(),
        field: fd.name().to_owned(),
        detail: format!("invalid int32 `{tok}`"),
    })
}

fn parse_u32_token(
    parent: &MessageDescriptor,
    fd: &FieldDescriptor,
    tok: &str,
) -> Result<u32, JsonError> {
    if is_valid_json_number_syntax(tok)
        && let Ok(canon) = canonicalize_json_number(tok)
        && let Ok(v) = canon.parse::<u32>()
    {
        return Ok(v);
    }
    Err(JsonError::TypeMismatch {
        message: parent.full_name().to_owned(),
        field: fd.name().to_owned(),
        detail: format!("invalid uint32 `{tok}`"),
    })
}

fn parse_i64_token(
    parent: &MessageDescriptor,
    fd: &FieldDescriptor,
    tok: &str,
) -> Result<i64, JsonError> {
    if is_valid_json_number_syntax(tok)
        && let Ok(canon) = canonicalize_json_number(tok)
        && let Ok(v) = canon.parse::<i64>()
    {
        return Ok(v);
    }
    Err(JsonError::TypeMismatch {
        message: parent.full_name().to_owned(),
        field: fd.name().to_owned(),
        detail: format!("invalid int64 `{tok}`"),
    })
}

fn parse_u64_token(
    parent: &MessageDescriptor,
    fd: &FieldDescriptor,
    tok: &str,
) -> Result<u64, JsonError> {
    if is_valid_json_number_syntax(tok)
        && let Ok(canon) = canonicalize_json_number(tok)
        && let Ok(v) = canon.parse::<u64>()
    {
        return Ok(v);
    }
    Err(JsonError::TypeMismatch {
        message: parent.full_name().to_owned(),
        field: fd.name().to_owned(),
        detail: format!("invalid uint64 `{tok}`"),
    })
}

fn is_valid_json_number_syntax(tok: &str) -> bool {
    let mut p = JsonParser {
        bytes: tok.as_bytes(),
        pos: 0,
    };
    p.parse_number().is_ok() && p.pos == p.bytes.len()
}

fn field_has_explicit_presence(desc: &MessageDescriptor, fd: &FieldDescriptor) -> bool {
    if fd.presence() != FieldPresence::Implicit {
        return true;
    }
    if let Some(oi) = fd.oneof_index()
        && !desc.oneofs()[oi as usize].is_synthetic()
    {
        return true;
    }
    false
}

fn is_default_singular_value(fv: &FieldValue) -> bool {
    match fv {
        FieldValue::Scalar(Scalar::Bool(false))
        | FieldValue::Scalar(Scalar::Int32(0))
        | FieldValue::Scalar(Scalar::Int64(0))
        | FieldValue::Scalar(Scalar::Uint32(0))
        | FieldValue::Scalar(Scalar::Uint64(0))
        | FieldValue::Scalar(Scalar::Enum(0)) => true,
        FieldValue::Scalar(Scalar::Float(f)) => f.to_bits() == 0,
        FieldValue::Scalar(Scalar::Double(d)) => d.to_bits() == 0,
        FieldValue::String(s) => s.is_empty(),
        FieldValue::Bytes(b) => b.is_empty(),
        _ => false,
    }
}

// Standard Protobuf Well-Known Types (ProtoJSON specification):
// `Value`, `Struct`, `ListValue`, `Empty`, `Timestamp`, `Duration`, `FieldMask`,
// scalar wrapper types (`*Value`), and `google.protobuf.Any`.

fn is_special_wkt(full_name: &str) -> bool {
    matches!(
        full_name,
        "google.protobuf.Value"
            | "google.protobuf.Struct"
            | "google.protobuf.ListValue"
            | "google.protobuf.Empty"
            | "google.protobuf.Timestamp"
            | "google.protobuf.Duration"
            | "google.protobuf.FieldMask"
            | "google.protobuf.Any"
            | "google.protobuf.DoubleValue"
            | "google.protobuf.FloatValue"
            | "google.protobuf.Int64Value"
            | "google.protobuf.UInt64Value"
            | "google.protobuf.Int32Value"
            | "google.protobuf.UInt32Value"
            | "google.protobuf.BoolValue"
            | "google.protobuf.StringValue"
            | "google.protobuf.BytesValue"
    )
}

fn wrapper_scalar_type(full_name: &str) -> Option<ScalarType> {
    match full_name {
        "google.protobuf.DoubleValue" => Some(ScalarType::Double),
        "google.protobuf.FloatValue" => Some(ScalarType::Float),
        "google.protobuf.Int64Value" => Some(ScalarType::Int64),
        "google.protobuf.UInt64Value" => Some(ScalarType::Uint64),
        "google.protobuf.Int32Value" => Some(ScalarType::Int32),
        "google.protobuf.UInt32Value" => Some(ScalarType::Uint32),
        "google.protobuf.BoolValue" => Some(ScalarType::Bool),
        "google.protobuf.StringValue" => Some(ScalarType::String),
        "google.protobuf.BytesValue" => Some(ScalarType::Bytes),
        _ => None,
    }
}

fn try_decode_wkt<'a>(
    pool: &'a DescriptorPool,
    desc: &'a MessageDescriptor,
    val: &SpanJson,
    mode: RedactionMode,
    opts: &JsonDecodeOptions,
    fp_cache: &mut HashMap<&'a str, TreeHash>,
) -> Result<Option<(ProtoNode, bool)>, JsonError> {
    let name = desc.full_name();
    match name {
        "google.protobuf.Value" => Ok(Some((decode_wkt_value(pool, desc, val, mode)?, false))),
        "google.protobuf.Struct" => Ok(Some((decode_wkt_struct(pool, desc, val, mode)?, false))),
        "google.protobuf.ListValue" => {
            Ok(Some((decode_wkt_list_value(pool, desc, val, mode)?, false)))
        }
        "google.protobuf.Empty" => Ok(Some(decode_wkt_empty(desc, val, mode, opts)?)),
        "google.protobuf.Timestamp" => Ok(Some((decode_wkt_timestamp(desc, val, mode)?, false))),
        "google.protobuf.Duration" => Ok(Some((decode_wkt_duration(desc, val, mode)?, false))),
        "google.protobuf.FieldMask" => Ok(Some((decode_wkt_field_mask(desc, val, mode)?, false))),
        "google.protobuf.Any" => Ok(Some(decode_wkt_any(pool, desc, val, mode, opts, fp_cache)?)),
        _ => {
            if let Some(st) = wrapper_scalar_type(name) {
                Ok(Some((decode_wkt_wrapper(desc, st, val, mode)?, false)))
            } else {
                Ok(None)
            }
        }
    }
}

fn try_encode_wkt(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
    opts: &JsonEncodeOptions,
    out: &mut String,
) -> Result<bool, JsonError> {
    let name = desc.full_name();
    match name {
        "google.protobuf.Value" => {
            encode_wkt_value(pool, desc, node, out)?;
            Ok(true)
        }
        "google.protobuf.Struct" => {
            encode_wkt_struct(pool, desc, node, out)?;
            Ok(true)
        }
        "google.protobuf.ListValue" => {
            encode_wkt_list_value(pool, desc, node, out)?;
            Ok(true)
        }
        "google.protobuf.Empty" => {
            encode_wkt_empty(desc, node, out)?;
            Ok(true)
        }
        "google.protobuf.Timestamp" => {
            encode_wkt_timestamp(desc, node, out)?;
            Ok(true)
        }
        "google.protobuf.Duration" => {
            encode_wkt_duration(desc, node, out)?;
            Ok(true)
        }
        "google.protobuf.FieldMask" => {
            encode_wkt_field_mask(desc, node, out)?;
            Ok(true)
        }
        "google.protobuf.Any" => {
            encode_wkt_any(pool, desc, node, opts, out)?;
            Ok(true)
        }
        _ => {
            if let Some(st) = wrapper_scalar_type(name) {
                encode_wkt_wrapper(desc, st, node, opts, out)?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }
}

fn decode_wkt_empty(
    desc: &MessageDescriptor,
    val: &SpanJson,
    mode: RedactionMode,
    opts: &JsonDecodeOptions,
) -> Result<(ProtoNode, bool), JsonError> {
    let SpanJsonKind::Object(entries) = &val.kind else {
        return Err(JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "<root>".into(),
            detail: "expected JSON object `{}` for google.protobuf.Empty".into(),
        });
    };
    if !entries.is_empty() && !opts.ignore_unknown_fields {
        return Err(JsonError::UnknownField {
            message: desc.full_name().to_owned(),
            field: entries[0].0.clone(),
        });
    }
    Ok((
        ProtoNode::new(mode, BTreeMap::new(), Vec::new()),
        !entries.is_empty(),
    ))
}

fn encode_wkt_empty(
    desc: &MessageDescriptor,
    node: &ProtoNode,
    out: &mut String,
) -> Result<(), JsonError> {
    for (&fnum, fv) in node.fields() {
        if matches!(fv, FieldValue::Stub(_)) {
            return Err(JsonError::RedactedStub {
                path: format!("{}.#{fnum}", desc.full_name()),
            });
        }
    }
    out.push_str("{}");
    Ok(())
}

const MIN_TIMESTAMP_SECS: i64 = -62_135_596_800; // 0001-01-01T00:00:00Z
const MAX_TIMESTAMP_SECS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
const MAX_DURATION_SECS: i64 = 315_576_000_000; // 10,000 years

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn parse_fixed_digits(s: &str) -> Option<u32> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn parse_fractional_nanos(frac: &str) -> Option<i32> {
    if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut nanos: i32 = 0;
    for b in frac.bytes() {
        nanos = nanos * 10 + i32::from(b - b'0');
    }
    for _ in frac.len()..9 {
        nanos *= 10;
    }
    Some(nanos)
}

fn write_fractional_nanos(out: &mut String, nanos: i32) {
    use std::fmt::Write as _;
    if nanos == 0 {
        return;
    }
    out.push('.');
    if nanos % 1_000_000 == 0 {
        let _ = write!(out, "{:03}", nanos / 1_000_000);
    } else if nanos % 1_000 == 0 {
        let _ = write!(out, "{:06}", nanos / 1_000);
    } else {
        let _ = write!(out, "{nanos:09}");
    }
}

fn decode_wkt_timestamp(
    desc: &MessageDescriptor,
    val: &SpanJson,
    mode: RedactionMode,
) -> Result<ProtoNode, JsonError> {
    let err = |detail: &str| JsonError::TypeMismatch {
        message: desc.full_name().to_owned(),
        field: "<root>".into(),
        detail: detail.to_owned(),
    };
    let SpanJsonKind::String(s) = &val.kind else {
        return Err(err(
            "expected RFC 3339 string for google.protobuf.Timestamp",
        ));
    };
    let bytes = s.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(err("invalid RFC 3339 timestamp syntax"));
    }
    let year = i64::from(parse_fixed_digits(&s[0..4]).ok_or_else(|| err("invalid year"))?);
    let month = parse_fixed_digits(&s[5..7]).ok_or_else(|| err("invalid month"))?;
    let day = parse_fixed_digits(&s[8..10]).ok_or_else(|| err("invalid day"))?;
    let hour = parse_fixed_digits(&s[11..13]).ok_or_else(|| err("invalid hour"))?;
    let min = parse_fixed_digits(&s[14..16]).ok_or_else(|| err("invalid minute"))?;
    let sec = parse_fixed_digits(&s[17..19]).ok_or_else(|| err("invalid second"))?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return Err(err("RFC 3339 date/time component out of range"));
    }
    let mut rest = &s[19..];
    let nanos = if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        let n = parse_fractional_nanos(&after_dot[..frac_len])
            .ok_or_else(|| err("invalid timestamp fractional seconds"))?;
        rest = &after_dot[frac_len..];
        n
    } else {
        0
    };
    let tz_offset_secs: i64 = if matches!(rest, "Z" | "z") {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.as_bytes()[0] == b'+' {
            1i64
        } else {
            -1i64
        };
        let th = parse_fixed_digits(&rest[1..3]).ok_or_else(|| err("invalid tz hour"))?;
        let tm = parse_fixed_digits(&rest[4..6]).ok_or_else(|| err("invalid tz minute"))?;
        if th > 23 || tm > 59 {
            return Err(err("timestamp timezone offset out of range"));
        }
        sign * (i64::from(th) * 3600 + i64::from(tm) * 60)
    } else {
        return Err(err("invalid RFC 3339 timezone suffix"));
    };

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)
        - tz_offset_secs;
    if !(MIN_TIMESTAMP_SECS..=MAX_TIMESTAMP_SECS).contains(&secs) {
        return Err(err("timestamp out of ProtoJSON 0001..9999 range"));
    }
    let mut fields = BTreeMap::new();
    if secs != 0 {
        fields.insert(1, FieldValue::Scalar(Scalar::Int64(secs)));
    }
    if nanos != 0 {
        fields.insert(2, FieldValue::Scalar(Scalar::Int32(nanos)));
    }
    Ok(ProtoNode::new(mode, fields, Vec::new()))
}

fn encode_wkt_timestamp(
    desc: &MessageDescriptor,
    node: &ProtoNode,
    out: &mut String,
) -> Result<(), JsonError> {
    use std::fmt::Write as _;
    let secs = match node.fields().get(&1) {
        None => 0i64,
        Some(FieldValue::Scalar(Scalar::Int64(v))) => *v,
        Some(FieldValue::Stub(_)) => {
            return Err(JsonError::RedactedStub {
                path: format!("{}.seconds", desc.full_name()),
            });
        }
        Some(_) => {
            return Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "seconds".into(),
                detail: "expected int64 seconds".into(),
            });
        }
    };
    let nanos = match node.fields().get(&2) {
        None => 0i32,
        Some(FieldValue::Scalar(Scalar::Int32(v))) => *v,
        Some(FieldValue::Stub(_)) => {
            return Err(JsonError::RedactedStub {
                path: format!("{}.nanos", desc.full_name()),
            });
        }
        Some(_) => {
            return Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "nanos".into(),
                detail: "expected int32 nanos".into(),
            });
        }
    };
    if !(MIN_TIMESTAMP_SECS..=MAX_TIMESTAMP_SECS).contains(&secs)
        || !(0..=999_999_999).contains(&nanos)
    {
        return Err(JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "<root>".into(),
            detail: "timestamp seconds/nanos out of valid ProtoJSON range".into(),
        });
    }
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    out.push('"');
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}"
    );
    write_fractional_nanos(out, nanos);
    out.push_str("Z\"");
    Ok(())
}

fn decode_wkt_duration(
    desc: &MessageDescriptor,
    val: &SpanJson,
    mode: RedactionMode,
) -> Result<ProtoNode, JsonError> {
    let err = |detail: &str| JsonError::TypeMismatch {
        message: desc.full_name().to_owned(),
        field: "<root>".into(),
        detail: detail.to_owned(),
    };
    let SpanJsonKind::String(s) = &val.kind else {
        return Err(err("expected duration string ending in `s`"));
    };
    let Some(body) = s.strip_suffix('s') else {
        return Err(err("duration string must end with `s`"));
    };
    if body.is_empty() {
        return Err(err("empty duration string"));
    }
    let (neg, unsigned) = match body.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, body),
    };
    let (int_str, frac_str) = match unsigned.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (unsigned, None),
    };
    if int_str.is_empty() || !int_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err("invalid duration integer seconds"));
    }
    let abs_secs = int_str
        .parse::<i64>()
        .map_err(|_| err("duration seconds out of range"))?;
    if abs_secs > MAX_DURATION_SECS {
        return Err(err("duration exceeds ProtoJSON +/-315576000000s range"));
    }
    let abs_nanos = match frac_str {
        Some(f) => parse_fractional_nanos(f).ok_or_else(|| err("invalid duration nanos"))?,
        None => 0,
    };
    let secs = if neg { -abs_secs } else { abs_secs };
    let nanos = if neg { -abs_nanos } else { abs_nanos };
    let mut fields = BTreeMap::new();
    if secs != 0 {
        fields.insert(1, FieldValue::Scalar(Scalar::Int64(secs)));
    }
    if nanos != 0 {
        fields.insert(2, FieldValue::Scalar(Scalar::Int32(nanos)));
    }
    Ok(ProtoNode::new(mode, fields, Vec::new()))
}

fn encode_wkt_duration(
    desc: &MessageDescriptor,
    node: &ProtoNode,
    out: &mut String,
) -> Result<(), JsonError> {
    use std::fmt::Write as _;
    let secs = match node.fields().get(&1) {
        None => 0i64,
        Some(FieldValue::Scalar(Scalar::Int64(v))) => *v,
        Some(FieldValue::Stub(_)) => {
            return Err(JsonError::RedactedStub {
                path: format!("{}.seconds", desc.full_name()),
            });
        }
        Some(_) => {
            return Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "seconds".into(),
                detail: "expected int64 seconds".into(),
            });
        }
    };
    let nanos = match node.fields().get(&2) {
        None => 0i32,
        Some(FieldValue::Scalar(Scalar::Int32(v))) => *v,
        Some(FieldValue::Stub(_)) => {
            return Err(JsonError::RedactedStub {
                path: format!("{}.nanos", desc.full_name()),
            });
        }
        Some(_) => {
            return Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "nanos".into(),
                detail: "expected int32 nanos".into(),
            });
        }
    };
    if secs.unsigned_abs() > (MAX_DURATION_SECS as u64)
        || nanos.unsigned_abs() > 999_999_999
        || (secs > 0 && nanos < 0)
        || (secs < 0 && nanos > 0)
    {
        return Err(JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "<root>".into(),
            detail: "duration seconds/nanos out of range or mismatched sign".into(),
        });
    }
    out.push('"');
    if secs < 0 || nanos < 0 {
        out.push('-');
    }
    let _ = write!(out, "{}", secs.unsigned_abs());
    write_fractional_nanos(out, nanos.abs());
    out.push_str("s\"");
    Ok(())
}

fn camel_to_snake_field_mask(path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("empty field mask path".into());
    }
    let mut out = String::with_capacity(path.len() + 4);
    for ch in path.chars() {
        if ch == '_' {
            return Err(format!(
                "JSON field mask path must not contain `_`: `{path}`"
            ));
        }
        if ch.is_ascii_uppercase() {
            out.push('_');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn snake_to_camel_field_mask(path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("empty field mask path".into());
    }
    let mut out = String::with_capacity(path.len());
    let mut upper_next = false;
    for ch in path.chars() {
        if ch.is_ascii_uppercase() {
            return Err(format!(
                "protobuf FieldMask path contains non-reversible uppercase char: `{path}`"
            ));
        }
        if ch == '_' {
            if upper_next {
                return Err(format!(
                    "consecutive underscores in FieldMask path: `{path}`"
                ));
            }
            upper_next = true;
        } else if upper_next {
            if !ch.is_ascii_lowercase() {
                return Err(format!(
                    "invalid character after `_` in FieldMask path: `{path}`"
                ));
            }
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    if upper_next {
        return Err(format!("trailing `_` in FieldMask path: `{path}`"));
    }
    Ok(out)
}

fn decode_wkt_field_mask(
    desc: &MessageDescriptor,
    val: &SpanJson,
    mode: RedactionMode,
) -> Result<ProtoNode, JsonError> {
    let SpanJsonKind::String(s) = &val.kind else {
        return Err(JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "paths".into(),
            detail: "expected comma-separated string for google.protobuf.FieldMask".into(),
        });
    };
    let mut fields = BTreeMap::new();
    if !s.is_empty() {
        let mut paths = Vec::new();
        for seg in s.split(',') {
            let snake =
                camel_to_snake_field_mask(seg).map_err(|detail| JsonError::TypeMismatch {
                    message: desc.full_name().to_owned(),
                    field: "paths".into(),
                    detail,
                })?;
            paths.push(FieldValue::String(Arc::from(snake.as_str())));
        }
        fields.insert(1, FieldValue::Repeated(Arc::from(paths)));
    }
    Ok(ProtoNode::new(mode, fields, Vec::new()))
}

fn encode_wkt_field_mask(
    desc: &MessageDescriptor,
    node: &ProtoNode,
    out: &mut String,
) -> Result<(), JsonError> {
    let mut joined = String::new();
    match node.fields().get(&1) {
        None => {}
        Some(FieldValue::Repeated(items)) => {
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    joined.push(',');
                }
                match item {
                    FieldValue::String(s) => {
                        let camel = snake_to_camel_field_mask(s).map_err(|detail| {
                            JsonError::TypeMismatch {
                                message: desc.full_name().to_owned(),
                                field: "paths".into(),
                                detail,
                            }
                        })?;
                        joined.push_str(&camel);
                    }
                    FieldValue::ColdString(_) => {
                        return Err(JsonError::ColdNode {
                            path: format!("{}.paths[{i}]", desc.full_name()),
                        });
                    }
                    FieldValue::Stub(_) => {
                        return Err(JsonError::RedactedStub {
                            path: format!("{}.paths[{i}]", desc.full_name()),
                        });
                    }
                    _ => {
                        return Err(JsonError::TypeMismatch {
                            message: desc.full_name().to_owned(),
                            field: "paths".into(),
                            detail: "expected string element in FieldMask.paths".into(),
                        });
                    }
                }
            }
        }
        Some(FieldValue::ColdRepeated(_)) => {
            return Err(JsonError::ColdNode {
                path: format!("{}.paths", desc.full_name()),
            });
        }
        Some(FieldValue::Stub(_)) => {
            return Err(JsonError::RedactedStub {
                path: format!("{}.paths", desc.full_name()),
            });
        }
        Some(_) => {
            return Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "paths".into(),
                detail: "expected repeated string field in FieldMask".into(),
            });
        }
    }
    write_json_string(out, &joined);
    Ok(())
}

fn decode_wkt_wrapper(
    desc: &MessageDescriptor,
    st: ScalarType,
    val: &SpanJson,
    mode: RedactionMode,
) -> Result<ProtoNode, JsonError> {
    let fd = desc.field(1).ok_or_else(|| JsonError::TypeMismatch {
        message: desc.full_name().to_owned(),
        field: "value".into(),
        detail: "wrapper descriptor missing field #1".into(),
    })?;
    let fv = decode_scalar(desc, fd, st, val)?;
    let mut fields = BTreeMap::new();
    if !is_default_singular_value(&fv) {
        fields.insert(1, fv);
    }
    Ok(ProtoNode::new(mode, fields, Vec::new()))
}

fn encode_wkt_wrapper(
    desc: &MessageDescriptor,
    st: ScalarType,
    node: &ProtoNode,
    opts: &JsonEncodeOptions,
    out: &mut String,
) -> Result<(), JsonError> {
    let fd = desc.field(1).ok_or_else(|| JsonError::TypeMismatch {
        message: desc.full_name().to_owned(),
        field: "value".into(),
        detail: "wrapper descriptor missing field #1".into(),
    })?;
    match node.fields().get(&1) {
        Some(FieldValue::Stub(_)) => Err(JsonError::RedactedStub {
            path: format!("{}.value", desc.full_name()),
        }),
        Some(fv) => encode_scalar(desc, fd, st, fv, opts, out),
        None => {
            let default_fv = match st {
                ScalarType::Bool => FieldValue::Scalar(Scalar::Bool(false)),
                ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32 => {
                    FieldValue::Scalar(Scalar::Int32(0))
                }
                ScalarType::Uint32 | ScalarType::Fixed32 => FieldValue::Scalar(Scalar::Uint32(0)),
                ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64 => {
                    FieldValue::Scalar(Scalar::Int64(0))
                }
                ScalarType::Uint64 | ScalarType::Fixed64 => FieldValue::Scalar(Scalar::Uint64(0)),
                ScalarType::Float => FieldValue::Scalar(Scalar::Float(0.0)),
                ScalarType::Double => FieldValue::Scalar(Scalar::Double(0.0)),
                ScalarType::String => FieldValue::String(Arc::from("")),
                ScalarType::Bytes => FieldValue::Bytes(Bytes::new()),
            };
            encode_scalar(desc, fd, st, &default_fv, opts, out)
        }
    }
}

fn decode_wkt_any<'a>(
    pool: &'a DescriptorPool,
    desc: &'a MessageDescriptor,
    val: &SpanJson,
    mode: RedactionMode,
    opts: &JsonDecodeOptions,
    fp_cache: &mut HashMap<&'a str, TreeHash>,
) -> Result<(ProtoNode, bool), JsonError> {
    let SpanJsonKind::Object(entries) = &val.kind else {
        return Err(JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "<root>".into(),
            detail: "expected JSON object for google.protobuf.Any".into(),
        });
    };
    if entries.is_empty() {
        return Ok((ProtoNode::new(mode, BTreeMap::new(), Vec::new()), false));
    }
    let Some(type_url) = entries.iter().find_map(|(k, v)| {
        if k == "@type" {
            match &v.kind {
                SpanJsonKind::String(s) => Some(s.as_str()),
                _ => None,
            }
        } else {
            None
        }
    }) else {
        return Err(JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "@type".into(),
            detail: "non-empty google.protobuf.Any requires string `@type` field".into(),
        });
    };
    let msg_name = strip_type_url_prefix(type_url).map_err(|e| JsonError::TypeMismatch {
        message: desc.full_name().to_owned(),
        field: "@type".into(),
        detail: e.to_string(),
    })?;
    let inner_desc = pool
        .message_by_name(msg_name)
        .ok_or_else(|| JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "@type".into(),
            detail: format!("unknown Any target message `{msg_name}` in descriptor pool"),
        })?;

    let (inner_node, saw_unknown) = if is_special_wkt(msg_name) {
        let mut saw_unk = false;
        let mut value_span: Option<&SpanJson> = None;
        for (k, v) in entries {
            if k == "@type" {
                continue;
            } else if k == "value" {
                value_span = Some(v);
            } else if opts.ignore_unknown_fields {
                saw_unk = true;
            } else {
                return Err(JsonError::UnknownField {
                    message: desc.full_name().to_owned(),
                    field: k.clone(),
                });
            }
        }
        let Some(vspan) = value_span else {
            return Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "value".into(),
                detail: format!("WKT Any `{msg_name}` requires `value` field"),
            });
        };
        let (n, _, child_unk) =
            decode_message(pool, inner_desc, vspan, None, mode, opts, fp_cache)?;
        (n, saw_unk || child_unk)
    } else {
        let rest_entries: Vec<(String, SpanJson)> = entries
            .iter()
            .filter(|(k, _)| k != "@type")
            .cloned()
            .collect();
        let inner_json = SpanJson {
            span: val.span.clone(),
            kind: SpanJsonKind::Object(rest_entries),
        };
        let (n, _, child_unk) =
            decode_message(pool, inner_desc, &inner_json, None, mode, opts, fp_cache)?;
        (n, child_unk)
    };

    let wire = CanonicalScheme
        .encode_node(pool, inner_desc, &inner_node)
        .map_err(|e| JsonError::Tree(format!("failed to encode Any payload `{msg_name}`: {e}")))?;

    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::String(Arc::from(type_url)));
    if !wire.is_empty() {
        fields.insert(2, FieldValue::Bytes(Bytes::from(wire)));
    }
    Ok((ProtoNode::new(mode, fields, Vec::new()), saw_unknown))
}

fn encode_wkt_any(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
    opts: &JsonEncodeOptions,
    out: &mut String,
) -> Result<(), JsonError> {
    let type_url = match node.fields().get(&1) {
        None => "",
        Some(FieldValue::String(s)) => s.as_ref(),
        Some(FieldValue::ColdString(_)) => {
            return Err(JsonError::ColdNode {
                path: format!("{}.type_url", desc.full_name()),
            });
        }
        Some(FieldValue::Stub(_)) => {
            return Err(JsonError::RedactedStub {
                path: format!("{}.type_url", desc.full_name()),
            });
        }
        Some(_) => {
            return Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "type_url".into(),
                detail: "expected string type_url".into(),
            });
        }
    };
    let value_bytes: &[u8] = match node.fields().get(&2) {
        None => &[],
        Some(FieldValue::Bytes(b)) => b.as_ref(),
        Some(FieldValue::ColdBytes(_)) => {
            return Err(JsonError::ColdNode {
                path: format!("{}.value", desc.full_name()),
            });
        }
        Some(FieldValue::Stub(_)) => {
            return Err(JsonError::RedactedStub {
                path: format!("{}.value", desc.full_name()),
            });
        }
        Some(_) => {
            return Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "value".into(),
                detail: "expected bytes value".into(),
            });
        }
    };

    if type_url.is_empty() && value_bytes.is_empty() {
        out.push_str("{}");
        return Ok(());
    }
    let msg_name = strip_type_url_prefix(type_url).map_err(|e| JsonError::TypeMismatch {
        message: desc.full_name().to_owned(),
        field: "type_url".into(),
        detail: e.to_string(),
    })?;
    let inner_desc = pool
        .message_by_name(msg_name)
        .ok_or_else(|| JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "type_url".into(),
            detail: format!("unknown Any target message `{msg_name}` in descriptor pool"),
        })?;
    let inner_arc = from_wire(pool, inner_desc, value_bytes, RedactionMode::None)
        .map_err(|e| JsonError::Tree(format!("failed to decode Any payload `{msg_name}`: {e}")))?;

    out.push_str("{\"@type\":");
    write_json_string(out, type_url);
    if is_special_wkt(msg_name) {
        out.push_str(",\"value\":");
        let encoded = to_json_with_options(pool, inner_desc, inner_arc.root(), opts)?;
        let s = std::str::from_utf8(&encoded).map_err(|_| JsonError::InvalidUtf8)?;
        out.push_str(s);
    } else {
        let encoded = to_json_with_options(pool, inner_desc, inner_arc.root(), opts)?;
        let s = std::str::from_utf8(&encoded).map_err(|_| JsonError::InvalidUtf8)?;
        let inner_body = s
            .strip_prefix('{')
            .and_then(|r| r.strip_suffix('}'))
            .unwrap_or(s);
        if !inner_body.is_empty() {
            out.push(',');
            out.push_str(inner_body);
        }
    }
    out.push('}');
    Ok(())
}

fn decode_wkt_value(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    val: &SpanJson,
    mode: RedactionMode,
) -> Result<ProtoNode, JsonError> {
    let mut fields = BTreeMap::new();
    match &val.kind {
        SpanJsonKind::Null => {
            fields.insert(1, FieldValue::Scalar(Scalar::Enum(0)));
        }
        SpanJsonKind::Number(n) => {
            let d = n.parse::<f64>().map_err(|_| JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "number_value".into(),
                detail: format!("invalid number `{n}`"),
            })?;
            if !d.is_finite() {
                return Err(JsonError::TypeMismatch {
                    message: desc.full_name().to_owned(),
                    field: "number_value".into(),
                    detail: format!("number overflows finite f64 `{n}`"),
                });
            }
            fields.insert(2, FieldValue::Scalar(Scalar::Double(d)));
        }
        SpanJsonKind::String(s) => {
            fields.insert(3, FieldValue::String(Arc::from(s.as_str())));
        }
        SpanJsonKind::Bool(b) => {
            fields.insert(4, FieldValue::Scalar(Scalar::Bool(*b)));
        }
        SpanJsonKind::Object(_) => {
            let struct_desc = pool
                .message_by_name("google.protobuf.Struct")
                .unwrap_or(desc);
            let s_node = decode_wkt_struct(pool, struct_desc, val, mode)?;
            fields.insert(5, FieldValue::Message(NodeRef::Hot(Arc::new(s_node))));
        }
        SpanJsonKind::Array(_) => {
            let list_desc = pool
                .message_by_name("google.protobuf.ListValue")
                .unwrap_or(desc);
            let l_node = decode_wkt_list_value(pool, list_desc, val, mode)?;
            fields.insert(6, FieldValue::Message(NodeRef::Hot(Arc::new(l_node))));
        }
    }
    Ok(ProtoNode::new(mode, fields, Vec::new()))
}

fn decode_wkt_struct(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    val: &SpanJson,
    mode: RedactionMode,
) -> Result<ProtoNode, JsonError> {
    let SpanJsonKind::Object(entries) = &val.kind else {
        return Err(JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "fields".into(),
            detail: "expected JSON object for google.protobuf.Struct".into(),
        });
    };
    let val_desc = pool
        .message_by_name("google.protobuf.Value")
        .unwrap_or(desc);
    let mut fields = BTreeMap::new();
    if !entries.is_empty() {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            let v_node = decode_wkt_value(pool, val_desc, v, mode)?;
            map.insert(
                MapKey::String(k.clone()),
                FieldValue::Message(NodeRef::Hot(Arc::new(v_node))),
            );
        }
        fields.insert(1, FieldValue::Map(Arc::new(map)));
    }
    Ok(ProtoNode::new(mode, fields, Vec::new()))
}

fn decode_wkt_list_value(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    val: &SpanJson,
    mode: RedactionMode,
) -> Result<ProtoNode, JsonError> {
    let SpanJsonKind::Array(items) = &val.kind else {
        return Err(JsonError::TypeMismatch {
            message: desc.full_name().to_owned(),
            field: "values".into(),
            detail: "expected JSON array for google.protobuf.ListValue".into(),
        });
    };
    let val_desc = pool
        .message_by_name("google.protobuf.Value")
        .unwrap_or(desc);
    let mut fields = BTreeMap::new();
    if !items.is_empty() {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let v_node = decode_wkt_value(pool, val_desc, item, mode)?;
            out.push(FieldValue::Message(NodeRef::Hot(Arc::new(v_node))));
        }
        fields.insert(1, FieldValue::Repeated(Arc::from(out)));
    }
    Ok(ProtoNode::new(mode, fields, Vec::new()))
}

// ---------------------------------------------------------------------------
// Typed ProtoJSON Encoding & MultiRep Subtree Splicing
// ---------------------------------------------------------------------------

/// Encode a hot [`ProtoNode`] into deterministic compact ProtoJSON bytes.
pub fn to_json(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
) -> Result<Vec<u8>, JsonError> {
    to_json_with_options(pool, desc, node, &JsonEncodeOptions::default())
}

/// Encode a hot [`ProtoNode`] into deterministic compact ProtoJSON bytes with explicit options.
pub fn to_json_with_options(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
    opts: &JsonEncodeOptions,
) -> Result<Vec<u8>, JsonError> {
    let mut out = String::new();
    let mut stats = JsonEmitStats::default();
    let mut used_raw = false;
    let mut kind_cache = HashMap::new();
    encode_message(
        pool,
        desc,
        node,
        None,
        None,
        opts,
        &mut kind_cache,
        &mut out,
        &mut stats,
        &mut used_raw,
    )?;
    Ok(out.into_bytes())
}

/// Encode a [`MultiRepArc`] into JSON [`Bytes`], splicing resident untouched subtree JSON slices
/// verbatim according to `opts.reuse_mode` and returning [`JsonEmitStats`].
pub fn to_json_multirep(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    arc: &MultiRepArc,
    opts: &JsonEncodeOptions,
) -> Result<(Bytes, JsonEmitStats), JsonError> {
    let mut out = String::new();
    let mut stats = JsonEmitStats::default();
    let mut used_raw = false;
    let mut kind_cache = HashMap::new();
    encode_message(
        pool,
        desc,
        arc.as_arc().root(),
        Some(arc.rep_tree().as_ref()),
        arc.arena().map(Arc::as_ref),
        opts,
        &mut kind_cache,
        &mut out,
        &mut stats,
        &mut used_raw,
    )?;
    Ok((Bytes::from(out.into_bytes()), stats))
}

fn cached_proto_crep_kind<'a>(
    pool: &'a DescriptorPool,
    desc: &'a MessageDescriptor,
    cache: &mut HashMap<&'a str, CrepKind>,
) -> CrepKind {
    let name = desc.full_name();
    if let Some(k) = cache.get(name) {
        return k.clone();
    }
    let fp = schema_fingerprint(pool, desc);
    let kind = CrepKind::proto_message_with_schema(name, fp);
    cache.insert(name, kind.clone());
    kind
}

#[allow(clippy::too_many_arguments)]
fn encode_message<'a>(
    pool: &'a DescriptorPool,
    desc: &'a MessageDescriptor,
    node: &ProtoNode,
    rep_node: Option<&RepNode>,
    arena: Option<&RepArena>,
    opts: &JsonEncodeOptions,
    kind_cache: &mut HashMap<&'a str, CrepKind>,
    out: &mut String,
    stats: &mut JsonEmitStats,
    used_raw_in_subtree: &mut bool,
) -> Result<(), JsonError> {
    let tracking_multirep = rep_node.is_some() || arena.is_some();
    let expected_kind = tracking_multirep.then(|| cached_proto_crep_kind(pool, desc, kind_cache));
    let params = opts.rep_params();
    let proto_json_rep = RepId::ProtoJson(params);

    // Check MultiRep cache directly on the descending `RepNode` (O(1), zero path clone) and fall
    // back to O(1) `RepArena::get` under this exact `(full_name, schema_fingerprint)` and
    // `RepId::ProtoJson(opts.rep_params())`.
    if let Some(ref kind) = expected_kind
        && opts.reuse_mode != JsonReuseMode::None
    {
        let local_match = rep_node.filter(|rn| rn.crep_kind() == kind);
        let allow_raw =
            opts.reuse_mode == JsonReuseMode::CanonicalOrRaw && params == JsonRepParams::default();

        let (hit, is_raw): (Option<Bytes>, bool) =
            if let Some(b) = local_match.and_then(|rn| rn.get(&proto_json_rep)) {
                (Some(b.clone()), false)
            } else if let Some(b) = allow_raw
                .then(|| local_match.and_then(|rn| rn.get(&RepId::JsonRaw)))
                .flatten()
            {
                // Prefer local JsonRaw before taking an arena lock if canonical wasn't cached locally,
                // unless arena has a canonical hit for exact params.
                if let Some(a) = arena
                    && let Ok(hash) = node.try_tree_hash()
                    && let Some(c) = a.get(&CrepId::new(kind.clone(), hash), &proto_json_rep)
                {
                    (Some(c), false)
                } else {
                    (Some(b.clone()), true)
                }
            } else if let Some(a) = arena
                && let Ok(hash) = node.try_tree_hash()
            {
                let crep = CrepId::new(kind.clone(), hash);
                if let Some(c) = a.get(&crep, &proto_json_rep) {
                    (Some(c), false)
                } else if allow_raw {
                    (a.get(&crep, &RepId::JsonRaw), true)
                } else {
                    (None, false)
                }
            } else {
                (None, false)
            };

        if let Some(slice) = hit
            && let Ok(s) = std::str::from_utf8(&slice)
        {
            out.push_str(s);
            stats.subtrees_reused += 1;
            stats.bytes_reused += slice.len();
            if is_raw {
                *used_raw_in_subtree = true;
            }
            return Ok(());
        }
    }

    let start_len = out.len();
    let reused_before = stats.bytes_reused;
    let encoded_before = stats.bytes_encoded;
    let mut subtree_used_raw = false;
    if try_encode_wkt(pool, desc, node, opts, out)? {
        record_encoded_subtree(
            expected_kind.as_ref(),
            node,
            arena,
            opts,
            &out[start_len..],
            reused_before,
            encoded_before,
            false,
            stats,
        );
        return Ok(());
    }

    out.push('{');
    let mut first = true;
    for (&fnum, fv) in node.fields() {
        let Some(fd) = desc.field(fnum) else {
            return Err(JsonError::UnknownField {
                message: desc.full_name().to_owned(),
                field: format!("#{fnum}"),
            });
        };
        let key_name = if opts.use_proto_names {
            fd.name()
        } else {
            fd.json_name()
        };
        if !first {
            out.push(',');
        }
        first = false;
        write_json_string(out, key_name);
        out.push(':');

        match fd.kind() {
            FieldKind::Singular(sk) => {
                let child_rep =
                    rep_node.and_then(|rn| rn.child(&RepChildKey::Field(fnum)).map(Arc::as_ref));
                encode_singular(
                    pool,
                    desc,
                    fd,
                    sk,
                    fv,
                    child_rep,
                    arena,
                    opts,
                    kind_cache,
                    out,
                    stats,
                    &mut subtree_used_raw,
                )?;
            }
            FieldKind::List(elem_kind) => match fv {
                FieldValue::Repeated(items) => {
                    out.push('[');
                    for (idx, item) in items.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        let child_rep = rep_node.and_then(|rn| {
                            rn.child(&RepChildKey::Index(fnum, idx)).map(Arc::as_ref)
                        });
                        encode_singular(
                            pool,
                            desc,
                            fd,
                            elem_kind,
                            item,
                            child_rep,
                            arena,
                            opts,
                            kind_cache,
                            out,
                            stats,
                            &mut subtree_used_raw,
                        )?;
                    }
                    out.push(']');
                }
                FieldValue::ColdRepeated(_) => {
                    return Err(JsonError::ColdNode {
                        path: format!("{}.{}", desc.full_name(), fd.name()),
                    });
                }
                FieldValue::Stub(_) => {
                    return Err(JsonError::RedactedStub {
                        path: format!("{}.{}", desc.full_name(), fd.name()),
                    });
                }
                _ => {
                    return Err(JsonError::TypeMismatch {
                        message: desc.full_name().to_owned(),
                        field: fd.name().to_owned(),
                        detail: "expected repeated field value".into(),
                    });
                }
            },
            FieldKind::Map {
                value: val_kind, ..
            } => {
                let owned_mm;
                let entries: &BTreeMap<MapKey, FieldValue> = match fv {
                    FieldValue::Map(m) => m.as_ref(),
                    FieldValue::MerkleMap(mm) => {
                        owned_mm =
                            mm.collect_entries_checked()
                                .map_err(|_| JsonError::ColdNode {
                                    path: format!("{}.{}", desc.full_name(), fd.name()),
                                })?;
                        &owned_mm
                    }
                    FieldValue::Stub(_) => {
                        return Err(JsonError::RedactedStub {
                            path: format!("{}.{}", desc.full_name(), fd.name()),
                        });
                    }
                    _ => {
                        return Err(JsonError::TypeMismatch {
                            message: desc.full_name().to_owned(),
                            field: fd.name().to_owned(),
                            detail: "expected map field value".into(),
                        });
                    }
                };
                // Sort by JSON key string for deterministic canonical output.
                let mut keyed: Vec<(String, &MapKey, &FieldValue)> = entries
                    .iter()
                    .map(|(k, v)| (map_key_to_json_string(k), k, v))
                    .collect();
                keyed.sort_by(|a, b| a.0.cmp(&b.0));

                out.push('{');
                for (i, (ks, mk, mv)) in keyed.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(out, &ks);
                    out.push(':');
                    let child_rep = rep_node.and_then(|rn| {
                        rn.child(&RepChildKey::MapKey(fnum, mk.clone()))
                            .map(Arc::as_ref)
                    });
                    encode_singular(
                        pool,
                        desc,
                        fd,
                        val_kind,
                        mv,
                        child_rep,
                        arena,
                        opts,
                        kind_cache,
                        out,
                        stats,
                        &mut subtree_used_raw,
                    )?;
                }
                out.push('}');
            }
        }
    }
    out.push('}');

    if subtree_used_raw {
        *used_raw_in_subtree = true;
    }
    record_encoded_subtree(
        expected_kind.as_ref(),
        node,
        arena,
        opts,
        &out[start_len..],
        reused_before,
        encoded_before,
        subtree_used_raw,
        stats,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_encoded_subtree(
    expected_kind: Option<&CrepKind>,
    node: &ProtoNode,
    arena: Option<&RepArena>,
    opts: &JsonEncodeOptions,
    encoded_slice: &str,
    reused_before: usize,
    encoded_before: usize,
    used_raw: bool,
    stats: &mut JsonEmitStats,
) {
    let child_reused = stats.bytes_reused.saturating_sub(reused_before);
    let child_encoded = stats.bytes_encoded.saturating_sub(encoded_before);
    let self_encoded = encoded_slice
        .len()
        .saturating_sub(child_reused)
        .saturating_sub(child_encoded);
    stats.subtrees_encoded += 1;
    stats.bytes_encoded += self_encoded;
    if opts.cache_canonical_in_arena
        && !used_raw
        && let Some(kind) = expected_kind
        && let Some(arena) = arena
        && let Ok(hash) = node.try_tree_hash()
    {
        arena.attach(
            CrepId::new(kind.clone(), hash),
            RepId::ProtoJson(opts.rep_params()),
            Bytes::copy_from_slice(encoded_slice.as_bytes()),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_singular<'a>(
    pool: &'a DescriptorPool,
    parent: &MessageDescriptor,
    fd: &FieldDescriptor,
    kind: SingularKind,
    fv: &FieldValue,
    rep_node: Option<&RepNode>,
    arena: Option<&RepArena>,
    opts: &JsonEncodeOptions,
    kind_cache: &mut HashMap<&'a str, CrepKind>,
    out: &mut String,
    stats: &mut JsonEmitStats,
    used_raw_in_subtree: &mut bool,
) -> Result<(), JsonError> {
    if matches!(fv, FieldValue::Stub(_)) {
        return Err(JsonError::RedactedStub {
            path: format!("{}.{}", parent.full_name(), fd.name()),
        });
    }
    match kind {
        SingularKind::Scalar(st) => encode_scalar(parent, fd, st, fv, opts, out),
        SingularKind::Enum(eidx) => {
            let n = match fv {
                FieldValue::Scalar(Scalar::Enum(n)) | FieldValue::Scalar(Scalar::Int32(n)) => *n,
                FieldValue::Scalar(Scalar::Int64(n)) => *n as i32,
                _ => {
                    return Err(JsonError::TypeMismatch {
                        message: parent.full_name().to_owned(),
                        field: fd.name().to_owned(),
                        detail: "expected enum integer scalar".into(),
                    });
                }
            };
            let edesc = pool.enumeration(eidx);
            if let Some(ev) = edesc.values().iter().find(|v| v.number() == n) {
                write_json_string(out, ev.name());
            } else {
                use std::fmt::Write as _;
                let _ = write!(out, "{n}");
            }
            Ok(())
        }
        SingularKind::Message(midx) => match fv {
            FieldValue::Message(NodeRef::Hot(child)) => {
                let child_desc = pool.message(midx);
                encode_message(
                    pool,
                    child_desc,
                    child,
                    rep_node,
                    arena,
                    opts,
                    kind_cache,
                    out,
                    stats,
                    used_raw_in_subtree,
                )
            }
            FieldValue::Message(NodeRef::Cold(_)) => Err(JsonError::ColdNode {
                path: format!("{}.{}", parent.full_name(), fd.name()),
            }),
            _ => Err(JsonError::TypeMismatch {
                message: parent.full_name().to_owned(),
                field: fd.name().to_owned(),
                detail: "expected nested message value".into(),
            }),
        },
    }
}

fn encode_scalar(
    parent: &MessageDescriptor,
    fd: &FieldDescriptor,
    st: ScalarType,
    fv: &FieldValue,
    opts: &JsonEncodeOptions,
    out: &mut String,
) -> Result<(), JsonError> {
    use std::fmt::Write as _;
    let err = |detail: &str| JsonError::TypeMismatch {
        message: parent.full_name().to_owned(),
        field: fd.name().to_owned(),
        detail: detail.to_owned(),
    };
    match (st, fv) {
        (ScalarType::Bool, FieldValue::Scalar(Scalar::Bool(b))) => {
            out.push_str(if *b { "true" } else { "false" });
        }
        (
            ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32,
            FieldValue::Scalar(Scalar::Int32(n)),
        ) => {
            let _ = write!(out, "{n}");
        }
        (ScalarType::Uint32 | ScalarType::Fixed32, FieldValue::Scalar(Scalar::Uint32(n))) => {
            let _ = write!(out, "{n}");
        }
        (
            ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64,
            FieldValue::Scalar(Scalar::Int64(n)),
        ) => {
            if opts.emit_int64_as_strings {
                let _ = write!(out, "\"{n}\"");
            } else {
                let _ = write!(out, "{n}");
            }
        }
        (ScalarType::Uint64 | ScalarType::Fixed64, FieldValue::Scalar(Scalar::Uint64(n))) => {
            if opts.emit_int64_as_strings {
                let _ = write!(out, "\"{n}\"");
            } else {
                let _ = write!(out, "{n}");
            }
        }
        (ScalarType::Float, FieldValue::Scalar(Scalar::Float(f))) => {
            if f.is_nan() {
                out.push_str("\"NaN\"");
            } else if *f == f32::INFINITY {
                out.push_str("\"Infinity\"");
            } else if *f == f32::NEG_INFINITY {
                out.push_str("\"-Infinity\"");
            } else {
                let _ = write!(out, "{f}");
            }
        }
        (ScalarType::Double, FieldValue::Scalar(Scalar::Double(d))) => {
            if d.is_nan() {
                out.push_str("\"NaN\"");
            } else if *d == f64::INFINITY {
                out.push_str("\"Infinity\"");
            } else if *d == f64::NEG_INFINITY {
                out.push_str("\"-Infinity\"");
            } else {
                let _ = write!(out, "{d}");
            }
        }
        (ScalarType::String, FieldValue::String(s)) => {
            write_json_string(out, s);
        }
        (ScalarType::String, FieldValue::ColdString(_)) => {
            return Err(JsonError::ColdNode {
                path: format!("{}.{}", parent.full_name(), fd.name()),
            });
        }
        (ScalarType::Bytes, FieldValue::Bytes(b)) => {
            out.push('"');
            encode_base64_into(b, out);
            out.push('"');
        }
        (ScalarType::Bytes, FieldValue::ColdBytes(_)) => {
            return Err(JsonError::ColdNode {
                path: format!("{}.{}", parent.full_name(), fd.name()),
            });
        }
        _ => return Err(err("scalar kind mismatch")),
    }
    Ok(())
}

fn map_key_to_json_string(k: &MapKey) -> String {
    match k {
        MapKey::String(s) => s.to_string(),
        MapKey::Bool(b) => b.to_string(),
        MapKey::Int(i) => i.to_string(),
        MapKey::Uint(u) => u.to_string(),
        _ => format!("{k:?}"),
    }
}

fn encode_wkt_value(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
    out: &mut String,
) -> Result<(), JsonError> {
    use std::fmt::Write as _;
    if node.fields().is_empty() {
        out.push_str("null");
        return Ok(());
    }
    if let Some(fv) = node.fields().get(&1) {
        return match fv {
            FieldValue::Scalar(Scalar::Enum(_)) | FieldValue::Scalar(Scalar::Int32(_)) => {
                out.push_str("null");
                Ok(())
            }
            FieldValue::Stub(_) => Err(JsonError::RedactedStub {
                path: format!("{}.null_value", desc.full_name()),
            }),
            _ => Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "null_value".into(),
                detail: "expected enum null_value".into(),
            }),
        };
    }
    if let Some(fv) = node.fields().get(&2) {
        return match fv {
            FieldValue::Scalar(Scalar::Double(d)) => {
                let d = *d;
                if d.is_nan() || d.is_infinite() {
                    return Err(JsonError::TypeMismatch {
                        message: desc.full_name().to_owned(),
                        field: "number_value".into(),
                        detail: "google.protobuf.Value cannot encode NaN or Infinity".into(),
                    });
                }
                if d.fract() == 0.0
                    && d >= (i64::MIN as f64)
                    && d <= (i64::MAX as f64)
                    && d.abs() < 1e15
                {
                    let _ = write!(out, "{}", d as i64);
                } else {
                    let _ = write!(out, "{d}");
                }
                Ok(())
            }
            FieldValue::Stub(_) => Err(JsonError::RedactedStub {
                path: format!("{}.number_value", desc.full_name()),
            }),
            _ => Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "number_value".into(),
                detail: "expected double number_value".into(),
            }),
        };
    }
    if let Some(fv) = node.fields().get(&3) {
        return match fv {
            FieldValue::String(s) => {
                write_json_string(out, s);
                Ok(())
            }
            FieldValue::ColdString(_) => Err(JsonError::ColdNode {
                path: format!("{}.string_value", desc.full_name()),
            }),
            FieldValue::Stub(_) => Err(JsonError::RedactedStub {
                path: format!("{}.string_value", desc.full_name()),
            }),
            _ => Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "string_value".into(),
                detail: "expected string string_value".into(),
            }),
        };
    }
    if let Some(fv) = node.fields().get(&4) {
        return match fv {
            FieldValue::Scalar(Scalar::Bool(b)) => {
                out.push_str(if *b { "true" } else { "false" });
                Ok(())
            }
            FieldValue::Stub(_) => Err(JsonError::RedactedStub {
                path: format!("{}.bool_value", desc.full_name()),
            }),
            _ => Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "bool_value".into(),
                detail: "expected bool bool_value".into(),
            }),
        };
    }
    if let Some(fv) = node.fields().get(&5) {
        return match fv {
            FieldValue::Message(NodeRef::Hot(s)) => {
                let struct_desc = pool
                    .message_by_name("google.protobuf.Struct")
                    .unwrap_or(desc);
                encode_wkt_struct(pool, struct_desc, s, out)
            }
            FieldValue::Message(NodeRef::Cold(_)) => Err(JsonError::ColdNode {
                path: format!("{}.struct_value", desc.full_name()),
            }),
            FieldValue::Stub(_) => Err(JsonError::RedactedStub {
                path: format!("{}.struct_value", desc.full_name()),
            }),
            _ => Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "struct_value".into(),
                detail: "expected message struct_value".into(),
            }),
        };
    }
    if let Some(fv) = node.fields().get(&6) {
        return match fv {
            FieldValue::Message(NodeRef::Hot(l)) => {
                let list_desc = pool
                    .message_by_name("google.protobuf.ListValue")
                    .unwrap_or(desc);
                encode_wkt_list_value(pool, list_desc, l, out)
            }
            FieldValue::Message(NodeRef::Cold(_)) => Err(JsonError::ColdNode {
                path: format!("{}.list_value", desc.full_name()),
            }),
            FieldValue::Stub(_) => Err(JsonError::RedactedStub {
                path: format!("{}.list_value", desc.full_name()),
            }),
            _ => Err(JsonError::TypeMismatch {
                message: desc.full_name().to_owned(),
                field: "list_value".into(),
                detail: "expected message list_value".into(),
            }),
        };
    }
    Err(JsonError::TypeMismatch {
        message: desc.full_name().to_owned(),
        field: "<root>".into(),
        detail: "unrecognized field in google.protobuf.Value".into(),
    })
}

fn encode_wkt_struct(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
    out: &mut String,
) -> Result<(), JsonError> {
    out.push('{');
    if let Some(fv) = node.fields().get(&1) {
        let owned_mm;
        let map_ref: &BTreeMap<MapKey, FieldValue> = match fv {
            FieldValue::Map(m) => m.as_ref(),
            FieldValue::MerkleMap(mm) => {
                owned_mm = mm
                    .collect_entries_checked()
                    .map_err(|_| JsonError::ColdNode {
                        path: format!("{}.fields", desc.full_name()),
                    })?;
                &owned_mm
            }
            FieldValue::Stub(_) => {
                return Err(JsonError::RedactedStub {
                    path: format!("{}.fields", desc.full_name()),
                });
            }
            _ => {
                return Err(JsonError::TypeMismatch {
                    message: desc.full_name().to_owned(),
                    field: "fields".into(),
                    detail: "expected map field in google.protobuf.Struct".into(),
                });
            }
        };
        let val_desc = pool
            .message_by_name("google.protobuf.Value")
            .unwrap_or(desc);
        for (i, (k, v)) in map_ref.iter().enumerate() {
            let MapKey::String(ks) = k else {
                return Err(JsonError::TypeMismatch {
                    message: desc.full_name().to_owned(),
                    field: "fields".into(),
                    detail: "expected string map key in google.protobuf.Struct".into(),
                });
            };
            if i > 0 {
                out.push(',');
            }
            write_json_string(out, ks);
            out.push(':');
            match v {
                FieldValue::Message(NodeRef::Hot(n)) => {
                    encode_wkt_value(pool, val_desc, n, out)?;
                }
                FieldValue::Message(NodeRef::Cold(_)) => {
                    return Err(JsonError::ColdNode {
                        path: format!("{}.fields[{ks}]", desc.full_name()),
                    });
                }
                FieldValue::Stub(_) => {
                    return Err(JsonError::RedactedStub {
                        path: format!("{}.fields[{ks}]", desc.full_name()),
                    });
                }
                _ => {
                    return Err(JsonError::TypeMismatch {
                        message: desc.full_name().to_owned(),
                        field: format!("fields[{ks}]"),
                        detail: "expected Value message in google.protobuf.Struct".into(),
                    });
                }
            }
        }
    }
    out.push('}');
    Ok(())
}

fn encode_wkt_list_value(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
    out: &mut String,
) -> Result<(), JsonError> {
    out.push('[');
    if let Some(fv) = node.fields().get(&1) {
        let items = match fv {
            FieldValue::Repeated(items) => items,
            FieldValue::ColdRepeated(_) => {
                return Err(JsonError::ColdNode {
                    path: format!("{}.values", desc.full_name()),
                });
            }
            FieldValue::Stub(_) => {
                return Err(JsonError::RedactedStub {
                    path: format!("{}.values", desc.full_name()),
                });
            }
            _ => {
                return Err(JsonError::TypeMismatch {
                    message: desc.full_name().to_owned(),
                    field: "values".into(),
                    detail: "expected repeated field in google.protobuf.ListValue".into(),
                });
            }
        };
        let val_desc = pool
            .message_by_name("google.protobuf.Value")
            .unwrap_or(desc);
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            match item {
                FieldValue::Message(NodeRef::Hot(n)) => {
                    encode_wkt_value(pool, val_desc, n, out)?;
                }
                FieldValue::Message(NodeRef::Cold(_)) => {
                    return Err(JsonError::ColdNode {
                        path: format!("{}.values[{i}]", desc.full_name()),
                    });
                }
                FieldValue::Stub(_) => {
                    return Err(JsonError::RedactedStub {
                        path: format!("{}.values[{i}]", desc.full_name()),
                    });
                }
                _ => {
                    return Err(JsonError::TypeMismatch {
                        message: desc.full_name().to_owned(),
                        field: format!("values[{i}]"),
                        detail: "expected Value message in google.protobuf.ListValue".into(),
                    });
                }
            }
        }
    }
    out.push(']');
    Ok(())
}

// ---------------------------------------------------------------------------
// Schemaless Canonical JSON-in-Proto (`CrepKind::JsonValue` / `stdarc.json.Value`)
// ---------------------------------------------------------------------------

/// Field numbers of the canonical JSON-in-Proto representation (`stdarc.json.Value`).
pub mod json_crep_field {
    /// `Value.null_value` (`bool`, always `true` when present).
    pub const NULL: u32 = 1;
    /// `Value.bool_value` (`bool`).
    pub const BOOL: u32 = 2;
    /// `Value.number_value` (`string`, exact canonicalized decimal).
    pub const NUMBER: u32 = 3;
    /// `Value.string_value` (`string`, unescaped UTF-8).
    pub const STRING: u32 = 4;
    /// `Value.array_value` (`stdarc.json.Array`).
    pub const ARRAY: u32 = 5;
    /// `Value.object_value` (`stdarc.json.Object`).
    pub const OBJECT: u32 = 6;
    /// `Array.elements` (`repeated Value`).
    pub const ARRAY_ELEMENTS: u32 = 1;
    /// `Object.members` (`map<string, Value>`).
    pub const OBJECT_MEMBERS: u32 = 1;
}

/// Build the [`FieldPath`] addressing a nested object member inside a [`CrepKind::JsonValue`]
/// (`stdarc.json.Value`) tree: e.g. `["a", "b"]` -> `#6 #1["a"] #6 #1["b"]`.
pub fn json_crep_object_path(keys: &[&str]) -> FieldPath {
    let mut steps = Vec::with_capacity(keys.len() * 2);
    for &k in keys {
        steps.push(PathStep::field(json_crep_field::OBJECT));
        steps.push(PathStep::key(
            json_crep_field::OBJECT_MEMBERS,
            MapKey::String(k.to_owned()),
        ));
    }
    FieldPath::new(steps)
}

/// Build the [`FieldPath`] addressing the canonical number field inside an object member path.
pub fn json_crep_number_path(keys: &[&str]) -> FieldPath {
    let mut steps = json_crep_object_path(keys).steps().to_vec();
    steps.push(PathStep::field(json_crep_field::NUMBER));
    FieldPath::new(steps)
}

/// Build the [`FieldPath`] addressing the string field inside an object member path.
pub fn json_crep_string_path(keys: &[&str]) -> FieldPath {
    let mut steps = json_crep_object_path(keys).steps().to_vec();
    steps.push(PathStep::field(json_crep_field::STRING));
    FieldPath::new(steps)
}

/// Exact arbitrary-precision decimal canonicalizer for RFC 8259 JSON number tokens.
///
/// Maps every pair of mathematically equal JSON numbers to the exact same canonical string
/// without IEEE-754 precision loss:
/// - `-0`, `-0.0`, `0e99`, `0.000` -> `"0"`
/// - `1`, `1.0`, `1.00`, `1e0`, `10e-1`, `0.1e1` -> `"1"`
/// - `0.50`, `5e-1` -> `"0.5"`
/// - `9007199254740993` -> `"9007199254740993"` (exact, no `f64` rounding)
/// - `10e99`, `0.1e101` -> `"1e100"`
pub fn canonicalize_json_number(token: &str) -> Result<String, JsonError> {
    let (neg, rest) = match token.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, token),
    };
    let (mantissa, exp): (&str, i64) = match rest.find(['e', 'E']) {
        Some(idx) => {
            let exp_str = &rest[idx + 1..];
            let exp_val = exp_str.parse::<i64>().map_err(|_| JsonError::Syntax {
                offset: 0,
                detail: format!("JSON exponent out of i64 range: `{token}`"),
            })?;
            (&rest[..idx], exp_val)
        }
        None => (rest, 0),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mantissa, ""),
    };

    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);

    let trimmed_leading = digits.trim_start_matches('0');
    if trimmed_leading.is_empty() {
        return Ok(String::from("0"));
    }
    let sig_end = trimmed_leading
        .rfind(|c: char| c != '0')
        .map(|i| i + 1)
        .unwrap_or(0);
    let trailing_zeros = (trimmed_leading.len() - sig_end) as i128;
    let sig = &trimmed_leading[..sig_end];

    let scale = i128::from(exp)
        .checked_sub(frac_part.len() as i128)
        .and_then(|s| s.checked_add(trailing_zeros))
        .ok_or_else(|| JsonError::Syntax {
            offset: 0,
            detail: format!("JSON exponent overflow: `{token}`"),
        })?;

    let dlen = sig.len() as i128;
    let mut out = String::new();
    if neg {
        out.push('-');
    }

    if (0..=20).contains(&scale) {
        out.push_str(sig);
        for _ in 0..scale {
            out.push('0');
        }
    } else if scale < 0 && (-scale) < dlen {
        let dot = (dlen + scale) as usize;
        out.push_str(&sig[..dot]);
        out.push('.');
        out.push_str(&sig[dot..]);
    } else if scale < 0 && (-scale - dlen) <= 6 {
        let zeros = (-scale - dlen) as usize;
        out.push_str("0.");
        for _ in 0..zeros {
            out.push('0');
        }
        out.push_str(sig);
    } else {
        // Canonical normalized scientific notation (`d0[.d1..]e<exp>`) using overflow-free i128.
        let sci_exp = scale
            .checked_add(dlen)
            .and_then(|s| s.checked_sub(1))
            .ok_or_else(|| JsonError::Syntax {
                offset: 0,
                detail: format!("JSON exponent overflow: `{token}`"),
            })?;
        out.push_str(&sig[..1]);
        if sig.len() > 1 {
            out.push('.');
            out.push_str(&sig[1..]);
        }
        use std::fmt::Write as _;
        let _ = write!(out, "e{sci_exp}");
    }
    Ok(out)
}

/// Decode any RFC 8259 JSON document into a schemaless canonical JSON-in-Proto [`ProtoArc`]
/// conforming to `stdarc.json.Value` (`CrepKind::JsonValue`).
///
/// Every pair of equivalent JSON documents produces the exact same `TreeHash` regardless of
/// whitespace, object key order, `\uXXXX` escape spelling, or decimal number notation.
pub fn from_json_value_crep(bytes: &[u8], mode: RedactionMode) -> Result<ProtoArc, JsonError> {
    let parsed = parse_span_json(bytes)?;
    let (node, _) = encode_span_as_json_crep(&parsed, None, mode)?;
    Ok(ProtoArc::from_node(Arc::new(node)))
}

/// Decode any RFC 8259 JSON [`Bytes`] into a [`MultiRepArc`] tagged with [`CrepKind::JsonValue`],
/// retaining zero-copy [`RepId::JsonRaw`] slices for the root and every nested JSON value in
/// O(N log N) using [`RepNodeBuilder`].
pub fn from_json_value_multirep(
    raw: Bytes,
    mode: RedactionMode,
    arena: Option<Arc<RepArena>>,
) -> Result<MultiRepArc, JsonError> {
    let parsed = parse_span_json(&raw)?;
    let (node, rep_node) = encode_span_as_json_crep(&parsed, Some(&raw), mode)?;
    let arc = ProtoArc::from_node(Arc::new(node));
    let rep_arc =
        rep_node.unwrap_or_else(|| Arc::new(RepNode::with_crep_kind(CrepKind::JsonValue)));
    let mut multi = MultiRepArc::with_crep_and_reps(CrepKind::JsonValue, arc, rep_arc);
    if let Some(a) = arena {
        multi = multi.with_arena(Arc::clone(&a));
        multi
            .index_into_arena(&a)
            .map_err(|e| JsonError::Tree(e.to_string()))?;
    }
    Ok(multi)
}

fn encode_span_as_json_crep(
    val: &SpanJson,
    raw: Option<&Bytes>,
    mode: RedactionMode,
) -> Result<(ProtoNode, Option<Arc<RepNode>>), JsonError> {
    let mut rep = raw.map(|buf| {
        let mut b = RepNodeBuilder::new(CrepKind::JsonValue);
        b.insert_rep(RepId::JsonRaw, buf.slice(val.span.clone()));
        b
    });
    let mut fields = BTreeMap::new();
    match &val.kind {
        SpanJsonKind::Null => {
            fields.insert(
                json_crep_field::NULL,
                FieldValue::Scalar(Scalar::Bool(true)),
            );
        }
        SpanJsonKind::Bool(b) => {
            fields.insert(json_crep_field::BOOL, FieldValue::Scalar(Scalar::Bool(*b)));
        }
        SpanJsonKind::Number(tok) => {
            let canon = canonicalize_json_number(tok)?;
            fields.insert(
                json_crep_field::NUMBER,
                FieldValue::String(Arc::from(canon.as_str())),
            );
        }
        SpanJsonKind::String(s) => {
            fields.insert(
                json_crep_field::STRING,
                FieldValue::String(Arc::from(s.as_str())),
            );
        }
        SpanJsonKind::Array(items) => {
            let mut arr_fields = BTreeMap::new();
            let mut arr_rep = raw.map(|_| RepNodeBuilder::new(CrepKind::JsonValue));
            if !items.is_empty() {
                let mut out = Vec::with_capacity(items.len());
                for (idx, item) in items.iter().enumerate() {
                    let (child_node, child_rep) = encode_span_as_json_crep(item, raw, mode)?;
                    out.push(FieldValue::Message(NodeRef::Hot(Arc::new(child_node))));
                    if let (Some(ab), Some(cr)) = (arr_rep.as_mut(), child_rep) {
                        ab.insert_child(
                            RepChildKey::Index(json_crep_field::ARRAY_ELEMENTS, idx),
                            cr,
                        );
                    }
                }
                arr_fields.insert(
                    json_crep_field::ARRAY_ELEMENTS,
                    FieldValue::Repeated(Arc::from(out)),
                );
            }
            let arr_node = ProtoNode::new(mode, arr_fields, Vec::new());
            fields.insert(
                json_crep_field::ARRAY,
                FieldValue::Message(NodeRef::Hot(Arc::new(arr_node))),
            );
            if let (Some(rb), Some(ab)) = (rep.as_mut(), arr_rep) {
                rb.insert_child(RepChildKey::Field(json_crep_field::ARRAY), ab.build_arc());
            }
        }
        SpanJsonKind::Object(entries) => {
            let mut obj_fields = BTreeMap::new();
            let mut obj_rep = raw.map(|_| RepNodeBuilder::new(CrepKind::JsonValue));
            if !entries.is_empty() {
                let mut map = BTreeMap::new();
                for (k, v) in entries {
                    let (child_node, child_rep) = encode_span_as_json_crep(v, raw, mode)?;
                    let mk = MapKey::String(k.clone());
                    if let (Some(ob), Some(cr)) = (obj_rep.as_mut(), child_rep) {
                        ob.insert_child(
                            RepChildKey::MapKey(json_crep_field::OBJECT_MEMBERS, mk.clone()),
                            cr,
                        );
                    }
                    map.insert(mk, FieldValue::Message(NodeRef::Hot(Arc::new(child_node))));
                }
                obj_fields.insert(
                    json_crep_field::OBJECT_MEMBERS,
                    FieldValue::Map(Arc::new(map)),
                );
            }
            let obj_node = ProtoNode::new(mode, obj_fields, Vec::new());
            fields.insert(
                json_crep_field::OBJECT,
                FieldValue::Message(NodeRef::Hot(Arc::new(obj_node))),
            );
            if let (Some(rb), Some(ob)) = (rep.as_mut(), obj_rep) {
                rb.insert_child(RepChildKey::Field(json_crep_field::OBJECT), ob.build_arc());
            }
        }
    }
    Ok((
        ProtoNode::new(mode, fields, Vec::new()),
        rep.map(RepNodeBuilder::build_arc),
    ))
}

/// Encode a canonical JSON-in-Proto [`ProtoNode`] (`stdarc.json.Value`) into deterministic compact
/// UTF-8 JSON bytes (sorted object keys, canonicalized numbers).
pub fn to_json_value_crep(node: &ProtoNode) -> Result<Vec<u8>, JsonError> {
    let mut out = String::new();
    let mut stats = JsonEmitStats::default();
    let mut path = Vec::new();
    let mut used_raw = false;
    emit_json_crep_node(
        node,
        None,
        &mut path,
        JsonReuseMode::None,
        &mut out,
        &mut stats,
        &mut used_raw,
    )?;
    Ok(out.into_bytes())
}

/// Encode a [`CrepKind::JsonValue`] [`MultiRepArc`] into UTF-8 JSON [`Bytes`], splicing untouched
/// nested JSON values verbatim according to `reuse_mode`.
pub fn to_json_value_multirep(
    arc: &MultiRepArc,
    reuse_mode: JsonReuseMode,
) -> Result<(Bytes, JsonEmitStats), JsonError> {
    let mut out = String::new();
    let mut stats = JsonEmitStats::default();
    let mut path = Vec::new();
    let mut used_raw = false;
    emit_json_crep_node(
        arc.as_arc().root(),
        Some(arc),
        &mut path,
        reuse_mode,
        &mut out,
        &mut stats,
        &mut used_raw,
    )?;
    Ok((Bytes::from(out.into_bytes()), stats))
}

fn emit_json_crep_node(
    node: &ProtoNode,
    multi: Option<&MultiRepArc>,
    path: &mut Vec<PathStep>,
    reuse_mode: JsonReuseMode,
    out: &mut String,
    stats: &mut JsonEmitStats,
    used_raw_in_subtree: &mut bool,
) -> Result<(), JsonError> {
    if let Some(m) = multi
        && reuse_mode != JsonReuseMode::None
    {
        let fp = FieldPath::new(path.clone());
        let (hit, is_raw) = match reuse_mode {
            JsonReuseMode::None => (None, false),
            JsonReuseMode::CanonicalOnly => (
                m.get_subtree_rep_for_kind(&fp, &CrepKind::JsonValue, &RepId::JsonCanonical),
                false,
            ),
            JsonReuseMode::CanonicalOrRaw => {
                if let Some(c) =
                    m.get_subtree_rep_for_kind(&fp, &CrepKind::JsonValue, &RepId::JsonCanonical)
                {
                    (Some(c), false)
                } else {
                    (
                        m.get_subtree_rep_for_kind(&fp, &CrepKind::JsonValue, &RepId::JsonRaw),
                        true,
                    )
                }
            }
        };
        if let Some(slice) = hit
            && let Ok(s) = std::str::from_utf8(&slice)
        {
            out.push_str(s);
            stats.subtrees_reused += 1;
            stats.bytes_reused += slice.len();
            if is_raw {
                *used_raw_in_subtree = true;
            }
            return Ok(());
        }
    }

    let start_len = out.len();
    let reused_before = stats.bytes_reused;
    let encoded_before = stats.bytes_encoded;
    let mut subtree_used_raw = false;
    if node.fields().is_empty() {
        out.push_str("null");
    } else if let Some(fv) = node.fields().get(&json_crep_field::NULL) {
        match fv {
            FieldValue::Scalar(Scalar::Bool(_)) => out.push_str("null"),
            FieldValue::Stub(_) => {
                return Err(JsonError::RedactedStub {
                    path: "stdarc.json.Value.null_value".into(),
                });
            }
            _ => {
                return Err(JsonError::TypeMismatch {
                    message: "stdarc.json.Value".into(),
                    field: "null_value".into(),
                    detail: "expected bool null_value".into(),
                });
            }
        }
    } else if let Some(fv) = node.fields().get(&json_crep_field::BOOL) {
        match fv {
            FieldValue::Scalar(Scalar::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
            FieldValue::Stub(_) => {
                return Err(JsonError::RedactedStub {
                    path: "stdarc.json.Value.bool_value".into(),
                });
            }
            _ => {
                return Err(JsonError::TypeMismatch {
                    message: "stdarc.json.Value".into(),
                    field: "bool_value".into(),
                    detail: "expected bool bool_value".into(),
                });
            }
        }
    } else if let Some(fv) = node.fields().get(&json_crep_field::NUMBER) {
        match fv {
            FieldValue::String(num) => out.push_str(num),
            FieldValue::ColdString(_) => {
                return Err(JsonError::ColdNode {
                    path: "stdarc.json.Value.number_value".into(),
                });
            }
            FieldValue::Stub(_) => {
                return Err(JsonError::RedactedStub {
                    path: "stdarc.json.Value.number_value".into(),
                });
            }
            _ => {
                return Err(JsonError::TypeMismatch {
                    message: "stdarc.json.Value".into(),
                    field: "number_value".into(),
                    detail: "expected string number_value".into(),
                });
            }
        }
    } else if let Some(fv) = node.fields().get(&json_crep_field::STRING) {
        match fv {
            FieldValue::String(s) => write_json_string(out, s),
            FieldValue::ColdString(_) => {
                return Err(JsonError::ColdNode {
                    path: "stdarc.json.Value.string_value".into(),
                });
            }
            FieldValue::Stub(_) => {
                return Err(JsonError::RedactedStub {
                    path: "stdarc.json.Value.string_value".into(),
                });
            }
            _ => {
                return Err(JsonError::TypeMismatch {
                    message: "stdarc.json.Value".into(),
                    field: "string_value".into(),
                    detail: "expected string string_value".into(),
                });
            }
        }
    } else if let Some(fv) = node.fields().get(&json_crep_field::ARRAY) {
        let arr = match fv {
            FieldValue::Message(NodeRef::Hot(arr)) => arr,
            FieldValue::Message(NodeRef::Cold(_)) => {
                return Err(JsonError::ColdNode {
                    path: "stdarc.json.Value.array_value".into(),
                });
            }
            FieldValue::Stub(_) => {
                return Err(JsonError::RedactedStub {
                    path: "stdarc.json.Value.array_value".into(),
                });
            }
            _ => {
                return Err(JsonError::TypeMismatch {
                    message: "stdarc.json.Value".into(),
                    field: "array_value".into(),
                    detail: "expected Array message".into(),
                });
            }
        };
        out.push('[');
        if let Some(arr_fv) = arr.fields().get(&json_crep_field::ARRAY_ELEMENTS) {
            let items = match arr_fv {
                FieldValue::Repeated(items) => items,
                FieldValue::ColdRepeated(_) => {
                    return Err(JsonError::ColdNode {
                        path: "stdarc.json.Array.elements".into(),
                    });
                }
                FieldValue::Stub(_) => {
                    return Err(JsonError::RedactedStub {
                        path: "stdarc.json.Array.elements".into(),
                    });
                }
                _ => {
                    return Err(JsonError::TypeMismatch {
                        message: "stdarc.json.Array".into(),
                        field: "elements".into(),
                        detail: "expected repeated elements field".into(),
                    });
                }
            };
            path.push(PathStep::field(json_crep_field::ARRAY));
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                match item {
                    FieldValue::Message(NodeRef::Hot(child)) => {
                        path.push(PathStep::index(json_crep_field::ARRAY_ELEMENTS, idx));
                        emit_json_crep_node(
                            child,
                            multi,
                            path,
                            reuse_mode,
                            out,
                            stats,
                            &mut subtree_used_raw,
                        )?;
                        path.pop();
                    }
                    FieldValue::Message(NodeRef::Cold(_)) => {
                        return Err(JsonError::ColdNode {
                            path: format!("array[{idx}]"),
                        });
                    }
                    FieldValue::Stub(_) => {
                        return Err(JsonError::RedactedStub {
                            path: format!("array[{idx}]"),
                        });
                    }
                    _ => {
                        return Err(JsonError::TypeMismatch {
                            message: "stdarc.json.Array".into(),
                            field: format!("elements[{idx}]"),
                            detail: "expected Value message element".into(),
                        });
                    }
                }
            }
            path.pop();
        }
        out.push(']');
    } else if let Some(fv) = node.fields().get(&json_crep_field::OBJECT) {
        let obj = match fv {
            FieldValue::Message(NodeRef::Hot(obj)) => obj,
            FieldValue::Message(NodeRef::Cold(_)) => {
                return Err(JsonError::ColdNode {
                    path: "stdarc.json.Value.object_value".into(),
                });
            }
            FieldValue::Stub(_) => {
                return Err(JsonError::RedactedStub {
                    path: "stdarc.json.Value.object_value".into(),
                });
            }
            _ => {
                return Err(JsonError::TypeMismatch {
                    message: "stdarc.json.Value".into(),
                    field: "object_value".into(),
                    detail: "expected Object message".into(),
                });
            }
        };
        out.push('{');
        if let Some(obj_fv) = obj.fields().get(&json_crep_field::OBJECT_MEMBERS) {
            let owned_mm;
            let entries: &BTreeMap<MapKey, FieldValue> = match obj_fv {
                FieldValue::Map(m) => m.as_ref(),
                FieldValue::MerkleMap(mm) => {
                    owned_mm = mm
                        .collect_entries_checked()
                        .map_err(|_| JsonError::ColdNode {
                            path: "object.members".into(),
                        })?;
                    &owned_mm
                }
                FieldValue::Stub(_) => {
                    return Err(JsonError::RedactedStub {
                        path: "object.members".into(),
                    });
                }
                _ => {
                    return Err(JsonError::TypeMismatch {
                        message: "stdarc.json.Object".into(),
                        field: "members".into(),
                        detail: "expected map field value".into(),
                    });
                }
            };
            path.push(PathStep::field(json_crep_field::OBJECT));
            for (i, (mk, mv)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let ks = map_key_to_json_string(mk);
                write_json_string(out, &ks);
                out.push(':');
                match mv {
                    FieldValue::Message(NodeRef::Hot(child)) => {
                        path.push(PathStep::key(json_crep_field::OBJECT_MEMBERS, mk.clone()));
                        emit_json_crep_node(
                            child,
                            multi,
                            path,
                            reuse_mode,
                            out,
                            stats,
                            &mut subtree_used_raw,
                        )?;
                        path.pop();
                    }
                    FieldValue::Message(NodeRef::Cold(_)) => {
                        return Err(JsonError::ColdNode {
                            path: format!("object[{ks}]"),
                        });
                    }
                    FieldValue::Stub(_) => {
                        return Err(JsonError::RedactedStub {
                            path: format!("object[{ks}]"),
                        });
                    }
                    _ => {
                        return Err(JsonError::TypeMismatch {
                            message: "stdarc.json.Object".into(),
                            field: format!("members[{ks}]"),
                            detail: "expected Value message in Object.members".into(),
                        });
                    }
                }
            }
            path.pop();
        }
        out.push('}');
    } else {
        return Err(JsonError::TypeMismatch {
            message: "stdarc.json.Value".into(),
            field: "<root>".into(),
            detail: "unrecognized json.Value node structure".into(),
        });
    }

    if subtree_used_raw {
        *used_raw_in_subtree = true;
    }
    let child_reused = stats.bytes_reused.saturating_sub(reused_before);
    let child_encoded = stats.bytes_encoded.saturating_sub(encoded_before);
    let self_encoded = (out.len() - start_len)
        .saturating_sub(child_reused)
        .saturating_sub(child_encoded);
    stats.subtrees_encoded += 1;
    stats.bytes_encoded += self_encoded;
    if !subtree_used_raw
        && let Some(m) = multi
        && let Some(arena) = m.arena()
        && let Ok(hash) = node.try_tree_hash()
    {
        arena.attach(
            CrepId::json_value(hash),
            RepId::JsonCanonical,
            Bytes::copy_from_slice(&out.as_bytes()[start_len..]),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// `EncodingScheme` Implementation: `JsonScheme` (`protoarc.encoding.ProtoJson`)
// ---------------------------------------------------------------------------

/// Canonical compact ProtoJSON encoding scheme (`protoarc.encoding.ProtoJson` `1.0.0`).
#[derive(Clone, Debug, Default)]
pub struct JsonScheme {
    pub decode: JsonDecodeOptions,
    pub encode: JsonEncodeOptions,
}

impl JsonScheme {
    pub fn new() -> Self {
        Self::default()
    }
}

impl EncodingScheme for JsonScheme {
    fn name(&self) -> &str {
        "protoarc.encoding.ProtoJson"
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
        let node = from_json_node(pool, desc, bytes, RedactionMode::None, &self.decode)
            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
        let canonical = to_json_with_options(pool, desc, &node, &self.encode)
            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
        if canonical.as_slice() != bytes {
            return Err(SchemeError::NonCanonical {
                offset: 0,
                rule: 1,
                detail: "JSON bytes differ from canonical compact ProtoJSON".into(),
            });
        }
        Ok(())
    }

    fn encode(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        let node = dynamic_to_proto_node(msg, RedactionMode::None)
            .map_err(|e| SchemeError::MalformedWire(e.to_string()))?;
        self.encode_node(pool, desc, &node)
    }

    fn encode_node(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        to_json_with_options(pool, desc, node, &self.encode)
            .map_err(|e| SchemeError::MalformedWire(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// RFC 4648 Base64 (Standard + URL-safe decode, Standard padded encode)
// ---------------------------------------------------------------------------

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode raw bytes as standard padded RFC 4648 base64 into `out`.
pub fn encode_base64_into(input: &[u8], out: &mut String) {
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 63) as usize] as char);
        out.push(B64_TABLE[(n & 63) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
            out.push(B64_TABLE[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
}

/// Decode standard or URL-safe base64 (padded or unpadded, per ProtoJSON spec).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim_end_matches('=');
    let pad_count = input.len() - trimmed.len();
    if pad_count > 2 {
        return Err("excessive base64 padding".into());
    }
    if pad_count > 0 && !input.len().is_multiple_of(4) {
        return Err("padded base64 length must be a multiple of 4".into());
    }
    if trimmed.len() % 4 == 1 {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    let bytes = trimmed.as_bytes();
    let mut saw_std = false;
    let mut saw_url = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let remain = bytes.len() - i;
        let mut vals = [0u8; 4];
        let take = remain.min(4);
        for j in 0..take {
            vals[j] = match bytes[i + j] {
                b'A'..=b'Z' => bytes[i + j] - b'A',
                b'a'..=b'z' => bytes[i + j] - b'a' + 26,
                b'0'..=b'9' => bytes[i + j] - b'0' + 52,
                b'+' => {
                    saw_std = true;
                    62
                }
                b'-' => {
                    saw_url = true;
                    62
                }
                b'/' => {
                    saw_std = true;
                    63
                }
                b'_' => {
                    saw_url = true;
                    63
                }
                other => return Err(format!("invalid base64 byte 0x{other:02x}")),
            };
        }
        if saw_std && saw_url {
            return Err("mixed standard and URL-safe base64 alphabets".into());
        }
        let n = (u32::from(vals[0]) << 18)
            | (u32::from(vals[1]) << 12)
            | (u32::from(vals[2]) << 6)
            | u32::from(vals[3]);
        match take {
            4 => {
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
                out.push(n as u8);
            }
            3 => {
                if (vals[2] & 0x03) != 0 {
                    return Err("non-canonical trailing base64 bits".into());
                }
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
            }
            2 => {
                if (vals[1] & 0x0F) != 0 {
                    return Err("non-canonical trailing base64 bits".into());
                }
                out.push((n >> 16) as u8);
            }
            _ => unreachable!(),
        }
        i += take;
    }
    Ok(out)
}
