//! Schemaless / dynamic `JSON ↔ ProtoArc` codec using canonical
//! `google.protobuf.Value` / `Struct` / `ListValue` field numbers.
//!
//! Any arbitrary JSON document becomes a content-addressed, CoW-shareable,
//! Merkle-hashable [`ProtoArc`] with deterministic [`TreeHash`](protoarc_tree::TreeHash)
//! independent of JSON object key ordering.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use protoarc_tree::{
    FieldValue, MapKey, NodeRef, ProtoArc, ProtoNode, RedactionMode, Scalar, Sha256Alg,
};

use crate::json_scanner::{JsonScanner, write_json_str};
use crate::{CodecError, CodecId, DEFAULT_MAX_DEPTH, FragmentCache};

// Canonical `google.protobuf.Value` field numbers:
const VALUE_NULL: u32 = 1;
const VALUE_NUMBER: u32 = 2;
const VALUE_STRING: u32 = 3;
const VALUE_BOOL: u32 = 4;
const VALUE_STRUCT: u32 = 5;
const VALUE_LIST: u32 = 6;

// Canonical `google.protobuf.Struct.fields` and `ListValue.values` field numbers:
const STRUCT_FIELDS: u32 = 1;
const LIST_VALUES: u32 = 1;

/// Parse any valid JSON value directly into a canonical `google.protobuf.Value` [`ProtoArc`].
pub fn json_to_dynamic_protoarc(json: &[u8], mode: RedactionMode) -> Result<ProtoArc, CodecError> {
    let mut scanner = JsonScanner::new(json, DEFAULT_MAX_DEPTH)?;
    let root = parse_dynamic_value(&mut scanner, mode)?;
    scanner.ensure_eof()?;
    Ok(ProtoArc::from_node(Arc::new(root)))
}

/// Encode a canonical `google.protobuf.Value` [`ProtoArc`] directly to UTF-8 JSON [`Bytes`].
pub fn dynamic_protoarc_to_json(arc: &ProtoArc) -> Result<Bytes, CodecError> {
    let mut out = BytesMut::with_capacity(256);
    write_dynamic_value(&mut out, arc.root())?;
    Ok(out.freeze())
}

/// Cached variant of [`dynamic_protoarc_to_json`] keyed by `arc.root_hash(&Sha256Alg)`.
pub fn dynamic_protoarc_to_json_cached(
    arc: &ProtoArc,
    cache: &FragmentCache,
) -> Result<Bytes, CodecError> {
    let hash = arc
        .root_hash(&Sha256Alg::default())
        .map_err(|e| CodecError::Unsupported(format!("root_hash failed: {e}")))?;
    cache.get_or_encode(hash, CodecId::Json, || dynamic_protoarc_to_json(arc))
}

fn parse_dynamic_value(
    s: &mut JsonScanner<'_>,
    mode: RedactionMode,
) -> Result<ProtoNode, CodecError> {
    let mut fields = BTreeMap::new();
    match s.peek() {
        Some(b'n') => {
            s.parse_null()?;
            fields.insert(VALUE_NULL, FieldValue::Scalar(Scalar::Enum(0)));
        }
        Some(b't') | Some(b'f') => {
            let b = s.parse_bool()?;
            fields.insert(VALUE_BOOL, FieldValue::Scalar(Scalar::Bool(b)));
        }
        Some(b'"') => {
            let st = s.parse_str()?;
            fields.insert(VALUE_STRING, FieldValue::String(Arc::from(st.as_ref())));
        }
        Some(b'-') | Some(b'0'..=b'9') => {
            let raw = s.parse_number_raw()?;
            let n = raw.parse::<f64>().map_err(|_| CodecError::TypeMismatch {
                field: "number_value".to_string(),
                message: format!("invalid JSON number '{raw}'"),
            })?;
            fields.insert(VALUE_NUMBER, FieldValue::Scalar(Scalar::Double(n)));
        }
        Some(b'[') => {
            s.enter_container()?;
            s.expect_byte(b'[')?;
            let mut elems = Vec::new();
            if s.peek() != Some(b']') {
                loop {
                    let child = parse_dynamic_value(s, mode)?;
                    elems.push(FieldValue::Message(NodeRef::Hot(Arc::new(child))));
                    match s.peek() {
                        Some(b',') => s.expect_byte(b',')?,
                        Some(b']') => break,
                        _ => return Err(s.err("expected ',' or ']' in dynamic JSON array")),
                    }
                }
            }
            s.expect_byte(b']')?;
            s.leave_container();
            let mut list_fields = BTreeMap::new();
            list_fields.insert(LIST_VALUES, FieldValue::Repeated(Arc::from(elems)));
            let list_node = ProtoNode::new(mode, list_fields, Vec::new());
            fields.insert(
                VALUE_LIST,
                FieldValue::Message(NodeRef::Hot(Arc::new(list_node))),
            );
        }
        Some(b'{') => {
            s.enter_container()?;
            s.expect_byte(b'{')?;
            let mut entries: BTreeMap<MapKey, FieldValue> = BTreeMap::new();
            if s.peek() != Some(b'}') {
                loop {
                    let k = s.parse_str()?;
                    s.expect_byte(b':')?;
                    let v = parse_dynamic_value(s, mode)?;
                    entries.insert(
                        MapKey::String(k.into_owned()),
                        FieldValue::Message(NodeRef::Hot(Arc::new(v))),
                    );
                    match s.peek() {
                        Some(b',') => s.expect_byte(b',')?,
                        Some(b'}') => break,
                        _ => return Err(s.err("expected ',' or '}' in dynamic JSON object")),
                    }
                }
            }
            s.expect_byte(b'}')?;
            s.leave_container();
            let mut struct_fields = BTreeMap::new();
            struct_fields.insert(STRUCT_FIELDS, FieldValue::Map(Arc::new(entries)));
            let struct_node = ProtoNode::new(mode, struct_fields, Vec::new());
            fields.insert(
                VALUE_STRUCT,
                FieldValue::Message(NodeRef::Hot(Arc::new(struct_node))),
            );
        }
        _ => return Err(s.err("expected JSON value")),
    }
    Ok(ProtoNode::new(mode, fields, Vec::new()))
}

fn write_dynamic_value(out: &mut BytesMut, node: &ProtoNode) -> Result<(), CodecError> {
    let fields = node.fields();
    if fields.contains_key(&VALUE_NULL) || fields.is_empty() {
        out.extend_from_slice(b"null");
        return Ok(());
    }
    if let Some(FieldValue::Scalar(Scalar::Bool(b))) = fields.get(&VALUE_BOOL) {
        out.extend_from_slice(if *b { b"true" } else { b"false" });
        return Ok(());
    }
    if let Some(FieldValue::Scalar(Scalar::Double(d))) = fields.get(&VALUE_NUMBER) {
        let d = *d;
        if d.is_finite() {
            if d.fract() == 0.0 && d >= (i64::MIN as f64) && d <= (i64::MAX as f64) {
                let _ = write!(out, "{}", d as i64);
            } else {
                let _ = write!(out, "{d}");
            }
        } else {
            out.extend_from_slice(b"null");
        }
        return Ok(());
    }
    if let Some(FieldValue::String(st)) = fields.get(&VALUE_STRING) {
        write_json_str(out, st);
        return Ok(());
    }
    if let Some(FieldValue::Message(NodeRef::Hot(list_node))) = fields.get(&VALUE_LIST) {
        out.put_u8(b'[');
        if let Some(FieldValue::Repeated(elems)) = list_node.fields().get(&LIST_VALUES) {
            for (i, el) in elems.iter().enumerate() {
                if i > 0 {
                    out.put_u8(b',');
                }
                match el {
                    FieldValue::Message(NodeRef::Hot(child)) => write_dynamic_value(out, child)?,
                    _ => {
                        return Err(CodecError::Unsupported(
                            "non-hot dynamic list element".into(),
                        ));
                    }
                }
            }
        }
        out.put_u8(b']');
        return Ok(());
    }
    if let Some(FieldValue::Message(NodeRef::Hot(struct_node))) = fields.get(&VALUE_STRUCT) {
        out.put_u8(b'{');
        if let Some(FieldValue::Map(map)) = struct_node.fields().get(&STRUCT_FIELDS) {
            for (i, (mk, mv)) in map.iter().enumerate() {
                if i > 0 {
                    out.put_u8(b',');
                }
                match mk {
                    MapKey::String(k) => write_json_str(out, k),
                    _ => {
                        return Err(CodecError::Unsupported(
                            "non-string dynamic struct key".into(),
                        ));
                    }
                }
                out.put_u8(b':');
                match mv {
                    FieldValue::Message(NodeRef::Hot(child)) => write_dynamic_value(out, child)?,
                    _ => {
                        return Err(CodecError::Unsupported(
                            "non-hot dynamic struct value".into(),
                        ));
                    }
                }
            }
        }
        out.put_u8(b'}');
        return Ok(());
    }
    Err(CodecError::Unsupported(
        "unrecognized dynamic ProtoArc node shape".into(),
    ))
}
