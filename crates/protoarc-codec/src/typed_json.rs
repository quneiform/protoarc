//! Strongly-typed, descriptor-guided streaming `JSON ↔ ProtoArc` codec.
//!
//! Zero `serde`, zero `serde_json::Value`, zero intermediate `DynamicMessage`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

use buffa_descriptor::{
    DescriptorPool, FieldDescriptor, FieldKind, MessageDescriptor, ScalarType, SingularKind,
};
use bytes::{BufMut, Bytes, BytesMut};
use protoarc_tree::{
    FieldValue, MapKey, NodeRef, ProtoArc, ProtoNode, RedactionMode, Scalar, Sha256Alg,
};

use crate::json_scanner::{JsonScanner, decode_base64, encode_base64_into, write_json_str};
use crate::{CodecError, CodecId, DEFAULT_MAX_DEPTH, FragmentCache};

/// Parse UTF-8 JSON bytes directly into a strongly-typed [`ProtoArc`] guided by `desc`.
pub fn json_to_protoarc(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    json: &[u8],
    mode: RedactionMode,
) -> Result<ProtoArc, CodecError> {
    let mut scanner = JsonScanner::new(json, DEFAULT_MAX_DEPTH)?;
    let node = parse_message(&mut scanner, pool, desc, mode)?;
    scanner.ensure_eof()?;
    Ok(ProtoArc::from_node(Arc::new(node)))
}

/// Encode a typed [`ProtoArc`] directly to UTF-8 JSON [`Bytes`] guided by `desc`.
pub fn protoarc_to_json(
    arc: &ProtoArc,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
) -> Result<Bytes, CodecError> {
    let mut out = BytesMut::with_capacity(256);
    write_node_json(&mut out, arc.root(), pool, desc, false)?;
    Ok(out.freeze())
}

/// Encode a projected [`ProtoArc`] to UTF-8 JSON [`Bytes`], omitting stubbed/cold fields
/// (such as untouched siblings produced by `project_arc_for_paths`).
pub fn protoarc_to_json_projected(
    arc: &ProtoArc,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
) -> Result<Bytes, CodecError> {
    let mut out = BytesMut::with_capacity(256);
    write_node_json(&mut out, arc.root(), pool, desc, true)?;
    Ok(out.freeze())
}

/// Encode a typed [`ProtoArc`] to UTF-8 JSON [`Bytes`], reusing a cached `Bytes`
/// slice by `arc.root_hash(&Sha256Alg)` when already present in `cache` (zero-copy `Bytes::clone()`).
pub fn protoarc_to_json_cached(
    arc: &ProtoArc,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    cache: &FragmentCache,
) -> Result<Bytes, CodecError> {
    let hash = arc
        .root_hash(&Sha256Alg::default())
        .map_err(|e| CodecError::Unsupported(format!("root_hash failed: {e}")))?;
    cache.get_or_encode(hash, CodecId::Json, || protoarc_to_json(arc, pool, desc))
}

fn is_implicit_default(val: &FieldValue) -> bool {
    match val {
        FieldValue::Scalar(sc) => sc.is_default(),
        FieldValue::String(s) => s.is_empty(),
        FieldValue::Bytes(b) => b.is_empty(),
        _ => false,
    }
}

fn find_field<'a>(desc: &'a MessageDescriptor, key: &str) -> Option<&'a FieldDescriptor> {
    desc.field_by_name(key)
        .or_else(|| desc.fields().iter().find(|f| f.json_name() == key))
}

fn parse_message(
    s: &mut JsonScanner<'_>,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    mode: RedactionMode,
) -> Result<ProtoNode, CodecError> {
    s.enter_container()?;
    s.expect_byte(b'{')?;
    let mut fields: BTreeMap<u32, FieldValue> = BTreeMap::new();

    if s.peek() == Some(b'}') {
        s.expect_byte(b'}')?;
        s.leave_container();
        return Ok(ProtoNode::new(mode, fields, Vec::new()));
    }

    loop {
        let key = s.parse_str()?;
        s.expect_byte(b':')?;
        if let Some(fd) = find_field(desc, &key) {
            if s.peek() == Some(b'n') {
                s.parse_null()?;
            } else {
                match fd.kind() {
                    FieldKind::Map { key: key_ty, value } => {
                        let map_val = parse_map_field(s, pool, fd, key_ty, value, mode)?;
                        fields.insert(fd.number(), map_val);
                    }
                    FieldKind::List(elem_kind) => {
                        let list_val = parse_repeated_field(s, pool, fd, elem_kind, mode)?;
                        fields.insert(fd.number(), list_val);
                    }
                    FieldKind::Singular(sk) => {
                        let val = parse_singular_value(s, pool, fd.name(), sk, mode)?;
                        if !is_implicit_default(&val) {
                            fields.insert(fd.number(), val);
                        }
                    }
                }
            }
        } else {
            s.skip_value()?;
        }

        match s.peek() {
            Some(b',') => {
                s.expect_byte(b',')?;
            }
            Some(b'}') => {
                s.expect_byte(b'}')?;
                s.leave_container();
                return Ok(ProtoNode::new(mode, fields, Vec::new()));
            }
            _ => return Err(s.err("expected ',' or '}' in JSON object")),
        }
    }
}

fn parse_repeated_field(
    s: &mut JsonScanner<'_>,
    pool: &DescriptorPool,
    fd: &FieldDescriptor,
    elem_kind: SingularKind,
    mode: RedactionMode,
) -> Result<FieldValue, CodecError> {
    s.enter_container()?;
    s.expect_byte(b'[')?;
    let mut elems = Vec::new();
    if s.peek() == Some(b']') {
        s.expect_byte(b']')?;
        s.leave_container();
        return Ok(FieldValue::Repeated(Arc::from(elems)));
    }
    loop {
        let v = parse_singular_value(s, pool, fd.name(), elem_kind, mode)?;
        elems.push(v);
        match s.peek() {
            Some(b',') => s.expect_byte(b',')?,
            Some(b']') => {
                s.expect_byte(b']')?;
                s.leave_container();
                return Ok(FieldValue::Repeated(Arc::from(elems)));
            }
            _ => return Err(s.err("expected ',' or ']' in JSON array")),
        }
    }
}

fn parse_map_field(
    s: &mut JsonScanner<'_>,
    pool: &DescriptorPool,
    fd: &FieldDescriptor,
    key_ty: ScalarType,
    val_kind: SingularKind,
    mode: RedactionMode,
) -> Result<FieldValue, CodecError> {
    s.enter_container()?;
    s.expect_byte(b'{')?;
    let mut map: BTreeMap<MapKey, FieldValue> = BTreeMap::new();
    if s.peek() == Some(b'}') {
        s.expect_byte(b'}')?;
        s.leave_container();
        return Ok(FieldValue::Map(Arc::new(map)));
    }
    loop {
        let raw_k = s.parse_str()?;
        s.expect_byte(b':')?;
        let mk = parse_map_key(&raw_k, key_ty, fd.name())?;
        let mv = parse_singular_value(s, pool, fd.name(), val_kind, mode)?;
        map.insert(mk, mv);
        match s.peek() {
            Some(b',') => s.expect_byte(b',')?,
            Some(b'}') => {
                s.expect_byte(b'}')?;
                s.leave_container();
                return Ok(FieldValue::Map(Arc::new(map)));
            }
            _ => return Err(s.err("expected ',' or '}' in JSON map object")),
        }
    }
}

fn parse_map_key(raw: &str, kind: ScalarType, field_name: &str) -> Result<MapKey, CodecError> {
    let mismatch = |msg: &str| CodecError::TypeMismatch {
        field: field_name.to_string(),
        message: msg.to_string(),
    };
    match kind {
        ScalarType::String => Ok(MapKey::String(raw.to_string())),
        ScalarType::Bool => match raw {
            "true" => Ok(MapKey::Bool(true)),
            "false" => Ok(MapKey::Bool(false)),
            _ => Err(mismatch("invalid bool map key")),
        },
        ScalarType::Int32
        | ScalarType::Sint32
        | ScalarType::Sfixed32
        | ScalarType::Int64
        | ScalarType::Sint64
        | ScalarType::Sfixed64 => raw
            .parse::<i64>()
            .map(MapKey::Int)
            .map_err(|_| mismatch("invalid signed int map key")),
        ScalarType::Uint32 | ScalarType::Fixed32 | ScalarType::Uint64 | ScalarType::Fixed64 => raw
            .parse::<u64>()
            .map(MapKey::Uint)
            .map_err(|_| mismatch("invalid unsigned int map key")),
        other => Err(CodecError::Unsupported(format!(
            "unsupported map key kind {other:?}"
        ))),
    }
}

fn parse_singular_value(
    s: &mut JsonScanner<'_>,
    pool: &DescriptorPool,
    fname: &str,
    sk: SingularKind,
    mode: RedactionMode,
) -> Result<FieldValue, CodecError> {
    let mismatch = |msg: String| CodecError::TypeMismatch {
        field: fname.to_string(),
        message: msg,
    };

    match sk {
        SingularKind::Scalar(ScalarType::Bool) => {
            Ok(FieldValue::Scalar(Scalar::Bool(s.parse_bool()?)))
        }
        SingularKind::Scalar(ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32) => {
            let v = parse_i64_or_quoted(s, fname)?;
            let v32 = i32::try_from(v).map_err(|_| mismatch(format!("{v} out of i32 range")))?;
            Ok(FieldValue::Scalar(Scalar::Int32(v32)))
        }
        SingularKind::Scalar(ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64) => {
            let v = parse_i64_or_quoted(s, fname)?;
            Ok(FieldValue::Scalar(Scalar::Int64(v)))
        }
        SingularKind::Scalar(ScalarType::Uint32 | ScalarType::Fixed32) => {
            let v = parse_u64_or_quoted(s, fname)?;
            let v32 = u32::try_from(v).map_err(|_| mismatch(format!("{v} out of u32 range")))?;
            Ok(FieldValue::Scalar(Scalar::Uint32(v32)))
        }
        SingularKind::Scalar(ScalarType::Uint64 | ScalarType::Fixed64) => {
            let v = parse_u64_or_quoted(s, fname)?;
            Ok(FieldValue::Scalar(Scalar::Uint64(v)))
        }
        SingularKind::Scalar(ScalarType::Float) => {
            let raw = s.parse_number_raw()?;
            let v = raw
                .parse::<f32>()
                .map_err(|_| mismatch(format!("invalid float '{raw}'")))?;
            Ok(FieldValue::Scalar(Scalar::Float(v)))
        }
        SingularKind::Scalar(ScalarType::Double) => {
            let raw = s.parse_number_raw()?;
            let v = raw
                .parse::<f64>()
                .map_err(|_| mismatch(format!("invalid double '{raw}'")))?;
            Ok(FieldValue::Scalar(Scalar::Double(v)))
        }
        SingularKind::Scalar(ScalarType::String) => {
            let st = s.parse_str()?;
            Ok(FieldValue::String(Arc::from(st.as_ref())))
        }
        SingularKind::Scalar(ScalarType::Bytes) => {
            let st = s.parse_str()?;
            let raw = decode_base64(st.as_ref())?;
            Ok(FieldValue::Bytes(Bytes::from(raw)))
        }
        SingularKind::Enum(eidx) => {
            let ed = pool.enumeration(eidx);
            if s.peek() == Some(b'"') {
                let name = s.parse_str()?;
                let ev = ed
                    .value_by_name(&name)
                    .ok_or_else(|| mismatch(format!("unknown enum value '{name}'")))?;
                Ok(FieldValue::Scalar(Scalar::Enum(ev.number())))
            } else {
                let v = parse_i64_or_quoted(s, fname)?;
                let v32 = i32::try_from(v).map_err(|_| mismatch("enum out of i32 range".into()))?;
                Ok(FieldValue::Scalar(Scalar::Enum(v32)))
            }
        }
        SingularKind::Message(midx) => {
            let sub_desc = pool.message(midx);
            let sub = parse_message(s, pool, sub_desc, mode)?;
            Ok(FieldValue::Message(NodeRef::Hot(Arc::new(sub))))
        }
    }
}

fn parse_i64_or_quoted(s: &mut JsonScanner<'_>, field: &str) -> Result<i64, CodecError> {
    if s.peek() == Some(b'"') {
        let st = s.parse_str()?;
        st.parse::<i64>().map_err(|_| CodecError::TypeMismatch {
            field: field.to_string(),
            message: format!("invalid i64 string '{st}'"),
        })
    } else {
        let raw = s.parse_number_raw()?;
        raw.parse::<i64>().map_err(|_| CodecError::TypeMismatch {
            field: field.to_string(),
            message: format!("invalid i64 '{raw}'"),
        })
    }
}

fn parse_u64_or_quoted(s: &mut JsonScanner<'_>, field: &str) -> Result<u64, CodecError> {
    if s.peek() == Some(b'"') {
        let st = s.parse_str()?;
        st.parse::<u64>().map_err(|_| CodecError::TypeMismatch {
            field: field.to_string(),
            message: format!("invalid u64 string '{st}'"),
        })
    } else {
        let raw = s.parse_number_raw()?;
        raw.parse::<u64>().map_err(|_| CodecError::TypeMismatch {
            field: field.to_string(),
            message: format!("invalid u64 '{raw}'"),
        })
    }
}

// ---------------------------------------------------------------------------
// Outbound: ProtoNode -> JSON BytesMut
// ---------------------------------------------------------------------------

fn is_stub_or_cold(val: &FieldValue) -> bool {
    matches!(
        val,
        FieldValue::Stub(_)
            | FieldValue::ColdBytes(_)
            | FieldValue::ColdString(_)
            | FieldValue::ColdRepeated(_)
            | FieldValue::Message(NodeRef::Cold(_))
    )
}

fn write_node_json(
    out: &mut BytesMut,
    node: &ProtoNode,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    skip_stubs: bool,
) -> Result<(), CodecError> {
    out.put_u8(b'{');
    let mut first = true;
    for (&fnum, val) in node.fields() {
        if skip_stubs && is_stub_or_cold(val) {
            continue;
        }
        let Some(fd) = desc.field(fnum) else {
            continue;
        };
        if !first {
            out.put_u8(b',');
        }
        first = false;
        write_json_str(out, fd.json_name());
        out.put_u8(b':');
        let sk = match fd.kind() {
            FieldKind::Singular(sk) | FieldKind::List(sk) | FieldKind::Map { value: sk, .. } => sk,
        };
        write_field_value_json(out, val, pool, fd.name(), sk, skip_stubs)?;
    }
    out.put_u8(b'}');
    Ok(())
}

fn write_field_value_json(
    out: &mut BytesMut,
    val: &FieldValue,
    pool: &DescriptorPool,
    fname: &str,
    sk: SingularKind,
    skip_stubs: bool,
) -> Result<(), CodecError> {
    match val {
        FieldValue::Scalar(sc) => write_scalar_json(out, *sc, pool, sk),
        FieldValue::String(s) => {
            write_json_str(out, s);
            Ok(())
        }
        FieldValue::Bytes(b) => {
            encode_base64_into(out, b);
            Ok(())
        }
        FieldValue::Message(NodeRef::Hot(sub)) => {
            let SingularKind::Message(midx) = sk else {
                return Err(CodecError::Schema(format!(
                    "message field '{fname}' missing descriptor"
                )));
            };
            write_node_json(out, sub, pool, pool.message(midx), skip_stubs)
        }
        FieldValue::Repeated(elems) => {
            out.put_u8(b'[');
            let mut first = true;
            for el in elems.iter() {
                if skip_stubs && is_stub_or_cold(el) {
                    continue;
                }
                if !first {
                    out.put_u8(b',');
                }
                first = false;
                write_field_value_json(out, el, pool, fname, sk, skip_stubs)?;
            }
            out.put_u8(b']');
            Ok(())
        }
        FieldValue::Map(map) => {
            out.put_u8(b'{');
            let mut first = true;
            for (mk, mv) in map.iter() {
                if skip_stubs && is_stub_or_cold(mv) {
                    continue;
                }
                if !first {
                    out.put_u8(b',');
                }
                first = false;
                write_map_key_json(out, mk);
                out.put_u8(b':');
                write_field_value_json(out, mv, pool, fname, sk, skip_stubs)?;
            }
            out.put_u8(b'}');
            Ok(())
        }
        FieldValue::Stub(_)
        | FieldValue::ColdBytes(_)
        | FieldValue::ColdString(_)
        | FieldValue::ColdRepeated(_)
        | FieldValue::Message(NodeRef::Cold(_)) => Err(CodecError::Unsupported(format!(
            "cannot serialize cold/stubbed field '{fname}' without hydration"
        ))),
        _ => Err(CodecError::Unsupported(format!(
            "unsupported FieldValue variant on '{fname}'"
        ))),
    }
}

fn write_scalar_json(
    out: &mut BytesMut,
    sc: Scalar,
    pool: &DescriptorPool,
    sk: SingularKind,
) -> Result<(), CodecError> {
    match sc {
        Scalar::Bool(b) => out.extend_from_slice(if b { b"true" } else { b"false" }),
        Scalar::Int32(v) => {
            let _ = write!(out, "{v}");
        }
        Scalar::Int64(v) => {
            let _ = write!(out, "{v}");
        }
        Scalar::Uint32(v) => {
            let _ = write!(out, "{v}");
        }
        Scalar::Uint64(v) => {
            let _ = write!(out, "{v}");
        }
        Scalar::Float(f) => {
            if f.is_finite() {
                let _ = write!(out, "{f}");
            } else {
                out.extend_from_slice(b"null");
            }
        }
        Scalar::Double(d) => {
            if d.is_finite() {
                let _ = write!(out, "{d}");
            } else {
                out.extend_from_slice(b"null");
            }
        }
        Scalar::Enum(num) => {
            if let SingularKind::Enum(eidx) = sk
                && let Some(ev) = pool.enumeration(eidx).value(num)
            {
                write_json_str(out, ev.name());
            } else {
                let _ = write!(out, "{num}");
            }
        }
        other => {
            return Err(CodecError::Unsupported(format!(
                "unsupported scalar {other:?}"
            )));
        }
    }
    Ok(())
}

fn write_map_key_json(out: &mut BytesMut, mk: &MapKey) {
    match mk {
        MapKey::String(s) => write_json_str(out, s),
        MapKey::Bool(b) => out.extend_from_slice(if *b { b"\"true\"" } else { b"\"false\"" }),
        MapKey::Int(v) => {
            let _ = write!(out, "\"{v}\"");
        }
        MapKey::Uint(v) => {
            let _ = write!(out, "\"{v}\"");
        }
        _ => out.extend_from_slice(b"\"\""),
    }
}
