//! JSON Schema → `FileDescriptorProto` / `DescriptorPool` adapter and deterministic
//! `.proto` text emitter.
//!
//! Converts JSON Schema documents (such as MCP tool `inputSchema`, ACP message schemas,
//! or OpenAPI object definitions) into strongly-typed protobuf descriptors so incoming
//! JSON payloads can be ingested directly into typed [`ProtoArc`](protoarc_tree::ProtoArc)
//! trees, and optionally emitted as clean, deterministic `.proto` source files.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
    FileDescriptorProto, FileDescriptorSet, MessageOptions,
};

use crate::json_scanner::JsonScanner;
use crate::{CodecError, DEFAULT_MAX_DEPTH};

/// Minimal internal AST for parsing JSON Schema objects without `serde_json`.
#[derive(Debug, Clone)]
enum JsVal {
    Null,
    Bool,
    Str(String),
    Num,
    Arr(Vec<JsVal>),
    Obj(BTreeMap<String, JsVal>),
}

impl JsVal {
    fn as_obj(&self) -> Option<&BTreeMap<String, JsVal>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JsVal]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }
}

fn parse_js_val(s: &mut JsonScanner<'_>) -> Result<JsVal, CodecError> {
    match s.peek() {
        Some(b'n') => {
            s.parse_null()?;
            Ok(JsVal::Null)
        }
        Some(b't') | Some(b'f') => {
            let _ = s.parse_bool()?;
            Ok(JsVal::Bool)
        }
        Some(b'"') => Ok(JsVal::Str(s.parse_str()?.into_owned())),
        Some(b'-') | Some(b'0'..=b'9') => {
            let _ = s.parse_number_raw()?;
            Ok(JsVal::Num)
        }
        Some(b'[') => {
            s.enter_container()?;
            s.expect_byte(b'[')?;
            let mut arr = Vec::new();
            if s.peek() != Some(b']') {
                loop {
                    arr.push(parse_js_val(s)?);
                    match s.peek() {
                        Some(b',') => s.expect_byte(b',')?,
                        Some(b']') => break,
                        _ => return Err(s.err("expected ',' or ']' in JSON Schema array")),
                    }
                }
            }
            s.expect_byte(b']')?;
            s.leave_container();
            Ok(JsVal::Arr(arr))
        }
        Some(b'{') => {
            s.enter_container()?;
            s.expect_byte(b'{')?;
            let mut map = BTreeMap::new();
            if s.peek() != Some(b'}') {
                loop {
                    let k = s.parse_str()?.into_owned();
                    s.expect_byte(b':')?;
                    let v = parse_js_val(s)?;
                    map.insert(k, v);
                    match s.peek() {
                        Some(b',') => s.expect_byte(b',')?,
                        Some(b'}') => break,
                        _ => return Err(s.err("expected ',' or '}' in JSON Schema object")),
                    }
                }
            }
            s.expect_byte(b'}')?;
            s.leave_container();
            Ok(JsVal::Obj(map))
        }
        _ => Err(s.err("expected JSON Schema value")),
    }
}

/// Convert a JSON Schema object (or a schema bundle with `$defs`/`definitions` + root)
/// into a deterministic [`FileDescriptorProto`].
///
/// Field numbers are assigned deterministically in sorted property-name order so
/// identical JSON Schemas always produce identical `FileDescriptorProto` bytes.
pub fn json_schema_to_file_descriptor(
    package: &str,
    root_message: &str,
    schema_json: &[u8],
) -> Result<FileDescriptorProto, CodecError> {
    let mut scanner = JsonScanner::new(schema_json, DEFAULT_MAX_DEPTH)?;
    let root_val = parse_js_val(&mut scanner)?;
    scanner.ensure_eof()?;

    let root_obj = root_val
        .as_obj()
        .ok_or_else(|| CodecError::Schema("JSON Schema root must be an object".into()))?;

    let mut top_messages = Vec::new();

    // Emit any `$defs` / `definitions` as top-level messages so `$ref` resolves cleanly.
    for defs_key in ["$defs", "definitions"] {
        if let Some(defs) = root_obj.get(defs_key).and_then(JsVal::as_obj) {
            for (def_name, def_val) in defs {
                if let Some(def_obj) = def_val.as_obj() {
                    let msg = build_message_descriptor(package, &to_pascal(def_name), def_obj)?;
                    top_messages.push(msg);
                }
            }
        }
    }

    let root_msg = build_message_descriptor(package, root_message, root_obj)?;
    top_messages.push(root_msg);

    let file_name = format!("{}.proto", package.replace('.', "/"));
    Ok(FileDescriptorProto {
        name: Some(file_name),
        package: Some(package.to_string()),
        syntax: Some("proto3".to_string()),
        message_type: top_messages,
        ..Default::default()
    })
}

/// Convenience helper returning a compiled [`DescriptorPool`] directly from a JSON Schema.
pub fn json_schema_to_descriptor_pool(
    package: &str,
    root_message: &str,
    schema_json: &[u8],
) -> Result<DescriptorPool, CodecError> {
    let fd = json_schema_to_file_descriptor(package, root_message, schema_json)?;
    let fds = FileDescriptorSet {
        file: vec![fd],
        ..Default::default()
    };
    DescriptorPool::new(fds)
        .map_err(|e| CodecError::Schema(format!("DescriptorPool build failed: {e}")))
}

fn build_message_descriptor(
    package: &str,
    msg_name: &str,
    obj: &BTreeMap<String, JsVal>,
) -> Result<DescriptorProto, CodecError> {
    let mut fields = Vec::new();
    let mut nested_types = Vec::new();
    let mut enum_types = Vec::new();

    if let Some(props) = obj.get("properties").and_then(JsVal::as_obj) {
        for (next_num, (prop_name, prop_val)) in (1i32..).zip(props.iter()) {
            let prop_obj = prop_val.as_obj().ok_or_else(|| {
                CodecError::Schema(format!("property '{prop_name}' schema must be an object"))
            })?;
            let field_name = to_snake(prop_name);
            let json_name = prop_name.clone();
            let fd = build_field_descriptor(
                package,
                msg_name,
                &field_name,
                &json_name,
                next_num,
                prop_obj,
                &mut nested_types,
                &mut enum_types,
            )?;
            fields.push(fd);
        }
    }

    Ok(DescriptorProto {
        name: Some(msg_name.to_string()),
        field: fields,
        nested_type: nested_types,
        enum_type: enum_types,
        ..Default::default()
    })
}

#[allow(clippy::too_many_arguments)]
fn build_field_descriptor(
    package: &str,
    parent_msg: &str,
    field_name: &str,
    json_name: &str,
    number: i32,
    prop_obj: &BTreeMap<String, JsVal>,
    nested_types: &mut Vec<DescriptorProto>,
    enum_types: &mut Vec<EnumDescriptorProto>,
) -> Result<FieldDescriptorProto, CodecError> {
    // 1. `$ref` to a `$defs` / `definitions` message
    if let Some(r) = prop_obj.get("$ref").and_then(JsVal::as_str) {
        let target = r.rsplit('/').next().unwrap_or(r);
        let type_name = format!(".{package}.{}", to_pascal(target));
        return Ok(FieldDescriptorProto {
            name: Some(field_name.to_string()),
            number: Some(number),
            label: Some(Label::LABEL_OPTIONAL),
            r#type: Some(FType::TYPE_MESSAGE),
            type_name: Some(type_name),
            json_name: Some(json_name.to_string()),
            ..Default::default()
        });
    }

    // 2. String enum
    if let Some(enum_vals) = prop_obj.get("enum").and_then(JsVal::as_arr) {
        let enum_name = to_pascal(field_name);
        let prefix = enum_name.to_ascii_uppercase();
        let mut values = vec![EnumValueDescriptorProto {
            name: Some(format!("{prefix}_UNSPECIFIED")),
            number: Some(0),
            ..Default::default()
        }];
        for (idx, ev) in enum_vals.iter().enumerate() {
            let raw = ev.as_str().unwrap_or("VALUE");
            let vname = format!("{prefix}_{}", sanitize_ident(raw).to_ascii_uppercase());
            values.push(EnumValueDescriptorProto {
                name: Some(vname),
                number: Some((idx + 1) as i32),
                ..Default::default()
            });
        }
        enum_types.push(EnumDescriptorProto {
            name: Some(enum_name.clone()),
            value: values,
            ..Default::default()
        });
        return Ok(FieldDescriptorProto {
            name: Some(field_name.to_string()),
            number: Some(number),
            label: Some(Label::LABEL_OPTIONAL),
            r#type: Some(FType::TYPE_ENUM),
            type_name: Some(format!(".{package}.{parent_msg}.{enum_name}")),
            json_name: Some(json_name.to_string()),
            ..Default::default()
        });
    }

    let ty = prop_obj
        .get("type")
        .and_then(JsVal::as_str)
        .unwrap_or("string");

    match ty {
        "string" => {
            let ftype = if prop_obj.get("contentEncoding").and_then(JsVal::as_str) == Some("base64")
                || prop_obj.get("format").and_then(JsVal::as_str) == Some("byte")
            {
                FType::TYPE_BYTES
            } else {
                FType::TYPE_STRING
            };
            Ok(scalar_field(field_name, json_name, number, ftype, false))
        }
        "integer" => Ok(scalar_field(
            field_name,
            json_name,
            number,
            FType::TYPE_INT64,
            false,
        )),
        "number" => Ok(scalar_field(
            field_name,
            json_name,
            number,
            FType::TYPE_DOUBLE,
            false,
        )),
        "boolean" => Ok(scalar_field(
            field_name,
            json_name,
            number,
            FType::TYPE_BOOL,
            false,
        )),
        "array" => {
            let item_obj = prop_obj.get("items").and_then(JsVal::as_obj);
            if let Some(io) = item_obj {
                let mut inner = build_field_descriptor(
                    package,
                    parent_msg,
                    field_name,
                    json_name,
                    number,
                    io,
                    nested_types,
                    enum_types,
                )?;
                inner.label = Some(Label::LABEL_REPEATED);
                Ok(inner)
            } else {
                Ok(scalar_field(
                    field_name,
                    json_name,
                    number,
                    FType::TYPE_STRING,
                    true,
                ))
            }
        }
        "object" => {
            // Map<string, V> via `additionalProperties` (when no fixed `properties`)
            if prop_obj.get("properties").is_none()
                && let Some(ap_obj) = prop_obj.get("additionalProperties").and_then(JsVal::as_obj)
            {
                let entry_name = format!("{}Entry", to_pascal(field_name));
                let mut entry_nested = Vec::new();
                let mut entry_enums = Vec::new();
                let val_fd = build_field_descriptor(
                    package,
                    &format!("{parent_msg}.{entry_name}"),
                    "value",
                    "value",
                    2,
                    ap_obj,
                    &mut entry_nested,
                    &mut entry_enums,
                )?;
                let entry_msg = DescriptorProto {
                    name: Some(entry_name.clone()),
                    field: vec![
                        scalar_field("key", "key", 1, FType::TYPE_STRING, false),
                        val_fd,
                    ],
                    nested_type: entry_nested,
                    enum_type: entry_enums,
                    options: Some(MessageOptions {
                        map_entry: Some(true),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                };
                nested_types.push(entry_msg);
                return Ok(FieldDescriptorProto {
                    name: Some(field_name.to_string()),
                    number: Some(number),
                    label: Some(Label::LABEL_REPEATED),
                    r#type: Some(FType::TYPE_MESSAGE),
                    type_name: Some(format!(".{package}.{parent_msg}.{entry_name}")),
                    json_name: Some(json_name.to_string()),
                    ..Default::default()
                });
            }

            // Nested message with `properties`
            let sub_name = to_pascal(field_name);
            let full_parent = format!("{parent_msg}.{sub_name}");
            let mut sub_msg = build_message_descriptor(package, &sub_name, prop_obj)?;
            // Qualify any nested enum/message references relative to parent
            for f in &mut sub_msg.field {
                if let Some(tn) = &mut f.type_name
                    && tn.starts_with(&format!(".{package}.{sub_name}."))
                {
                    *tn = tn.replacen(
                        &format!(".{package}.{sub_name}."),
                        &format!(".{package}.{full_parent}."),
                        1,
                    );
                }
            }
            nested_types.push(sub_msg);
            Ok(FieldDescriptorProto {
                name: Some(field_name.to_string()),
                number: Some(number),
                label: Some(Label::LABEL_OPTIONAL),
                r#type: Some(FType::TYPE_MESSAGE),
                type_name: Some(format!(".{package}.{full_parent}")),
                json_name: Some(json_name.to_string()),
                ..Default::default()
            })
        }
        _ => Ok(scalar_field(
            field_name,
            json_name,
            number,
            FType::TYPE_STRING,
            false,
        )),
    }
}

fn scalar_field(
    name: &str,
    json_name: &str,
    number: i32,
    ty: FType,
    repeated: bool,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(number),
        label: Some(if repeated {
            Label::LABEL_REPEATED
        } else {
            Label::LABEL_OPTIONAL
        }),
        r#type: Some(ty),
        json_name: Some(json_name.to_string()),
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Deterministic `.proto` source text emitter
// ---------------------------------------------------------------------------

/// Emit clean, deterministic `syntax = "proto3";` `.proto` source text from a
/// [`FileDescriptorProto`].
pub fn file_descriptor_to_proto_text(fd: &FileDescriptorProto) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "syntax = \"proto3\";");
    if let Some(pkg) = fd.package.as_deref()
        && !pkg.is_empty()
    {
        let _ = writeln!(out);
        let _ = writeln!(out, "package {pkg};");
    }
    for e in &fd.enum_type {
        let _ = writeln!(out);
        emit_enum(&mut out, e, 0);
    }
    for m in &fd.message_type {
        let _ = writeln!(out);
        emit_message(&mut out, m, 0);
    }
    out
}

fn emit_enum(out: &mut String, e: &EnumDescriptorProto, indent: usize) {
    let pad = "  ".repeat(indent);
    let _ = writeln!(out, "{pad}enum {} {{", e.name.as_deref().unwrap_or("Enum"));
    for v in &e.value {
        let _ = writeln!(
            out,
            "{pad}  {} = {};",
            v.name.as_deref().unwrap_or("UNSPECIFIED"),
            v.number.unwrap_or(0)
        );
    }
    let _ = writeln!(out, "{pad}}}");
}

fn emit_message(out: &mut String, m: &DescriptorProto, indent: usize) {
    let pad = "  ".repeat(indent);
    let _ = writeln!(
        out,
        "{pad}message {} {{",
        m.name.as_deref().unwrap_or("Message")
    );

    // Collect map-entry nested messages so we emit `map<K, V>` instead of synthetic Entry messages.
    let map_entries: BTreeMap<&str, &DescriptorProto> = m
        .nested_type
        .iter()
        .filter(|nt| nt.options.as_option().and_then(|o| o.map_entry) == Some(true))
        .filter_map(|nt| nt.name.as_deref().map(|n| (n, nt)))
        .collect();

    for e in &m.enum_type {
        emit_enum(out, e, indent + 1);
    }
    for nt in &m.nested_type {
        if nt.options.as_option().and_then(|o| o.map_entry) == Some(true) {
            continue;
        }
        emit_message(out, nt, indent + 1);
    }

    for f in &m.field {
        let fname = f.name.as_deref().unwrap_or("field");
        let fnum = f.number.unwrap_or(0);
        if f.label == Some(Label::LABEL_REPEATED)
            && f.r#type == Some(FType::TYPE_MESSAGE)
            && let Some(tn) = f.type_name.as_deref()
            && let Some(short) = tn.rsplit('.').next()
            && let Some(entry) = map_entries.get(short)
        {
            let k_ty = entry
                .field
                .iter()
                .find(|ef| ef.number == Some(1))
                .map(proto_field_type_str)
                .unwrap_or_else(|| "string".to_string());
            let v_ty = entry
                .field
                .iter()
                .find(|ef| ef.number == Some(2))
                .map(proto_field_type_str)
                .unwrap_or_else(|| "string".to_string());
            let _ = writeln!(out, "{pad}  map<{k_ty}, {v_ty}> {fname} = {fnum};");
            continue;
        }
        let repeated = if f.label == Some(Label::LABEL_REPEATED) {
            "repeated "
        } else {
            ""
        };
        let ty = proto_field_type_str(f);
        let _ = writeln!(out, "{pad}  {repeated}{ty} {fname} = {fnum};");
    }
    let _ = writeln!(out, "{pad}}}");
}

fn proto_field_type_str(f: &FieldDescriptorProto) -> String {
    match f.r#type.unwrap_or(FType::TYPE_STRING) {
        FType::TYPE_DOUBLE => "double".to_string(),
        FType::TYPE_FLOAT => "float".to_string(),
        FType::TYPE_INT64 => "int64".to_string(),
        FType::TYPE_UINT64 => "uint64".to_string(),
        FType::TYPE_INT32 => "int32".to_string(),
        FType::TYPE_FIXED64 => "fixed64".to_string(),
        FType::TYPE_FIXED32 => "fixed32".to_string(),
        FType::TYPE_BOOL => "bool".to_string(),
        FType::TYPE_STRING => "string".to_string(),
        FType::TYPE_BYTES => "bytes".to_string(),
        FType::TYPE_UINT32 => "uint32".to_string(),
        FType::TYPE_SFIXED32 => "sfixed32".to_string(),
        FType::TYPE_SFIXED64 => "sfixed64".to_string(),
        FType::TYPE_SINT32 => "sint32".to_string(),
        FType::TYPE_SINT64 => "sint64".to_string(),
        FType::TYPE_MESSAGE | FType::TYPE_ENUM | FType::TYPE_GROUP => f
            .type_name
            .as_deref()
            .and_then(|tn| tn.rsplit('.').next())
            .unwrap_or("bytes")
            .to_string(),
    }
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

fn to_pascal(raw: &str) -> String {
    let mut out = String::new();
    let mut cap = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if cap {
                out.push(ch.to_ascii_uppercase());
                cap = false;
            } else {
                out.push(ch);
            }
        } else {
            cap = true;
        }
    }
    if out.is_empty() {
        "Message".to_string()
    } else {
        out
    }
}

fn to_snake(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut prev_lower = false;
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() {
            if prev_lower {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower = false;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else if !out.ends_with('_') && !out.is_empty() {
            out.push('_');
            prev_lower = false;
        }
    }
    if out.is_empty() {
        "field".to_string()
    } else {
        out
    }
}
