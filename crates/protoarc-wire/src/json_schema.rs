// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Draft 2020-12 JSON Schema generation directly from Protobuf [`MessageDescriptor`]s.
//!
//! Designed so MCP tools, HTTP endpoints, and external JSON validators can derive authoritative
//! JSON Schemas from `.proto` descriptors — including `.proto` comments from `source_code_info`
//! when compiled with `--include_source_info` — instead of hand-authoring duplicate schemas.

use std::collections::{BTreeMap, BTreeSet};

use buffa::Message as _;
use buffa::editions::FieldPresence;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, EnumDescriptorProto, FileDescriptorSet, ServiceDescriptorProto,
};
use buffa_descriptor::{
    DescriptorPool, FieldDescriptor, FieldKind, MessageDescriptor, ScalarType, SingularKind,
};
use protoarc_tree::ProjectionMask;

use crate::json::{JsonError, JsonValue, encode_json_value};

/// Options controlling JSON Schema emission.
#[derive(Clone, Debug)]
pub struct JsonSchemaOptions {
    /// Emit `"$schema": "https://json-schema.org/draft/2020-12/schema"` at root (default: `true`).
    pub include_meta_schema: bool,
    /// Use original `.proto` snake_case names instead of lowerCamelCase `json_name` (default: `false`).
    pub use_proto_names: bool,
    /// Represent 64-bit integer fields as `{"oneOf":[{"type":"integer"},{"type":"string"}]}`
    /// (default: `true`, matching ProtoJSON). When `false`, emits `{"type":"integer"}`.
    pub allow_int64_strings: bool,
    /// Mark explicit-presence non-oneof fields in `required` (default: `false`; only
    /// `LEGACY_REQUIRED` fields and [`Self::required_fields`] are marked required unless enabled).
    pub require_explicit_fields: bool,
    /// Explicit per-field required overrides on the root message (accepts either `.proto` snake_case
    /// or ProtoJSON `json_name`). Useful under `edition = "2023"` where explicit presence is default.
    pub required_fields: BTreeSet<String>,
    /// Optional recursive disclosure/projection mask (e.g. from `UseClassSieve::mask_for_class`).
    /// When set, withheld fields are omitted from `properties`, `required`, and `oneof` rules.
    pub projection_mask: Option<ProjectionMask>,
    /// Inline non-cyclic nested message schemas directly instead of emitting `$defs`/`$ref`
    /// (default: `false`). Useful for strict LLM tool-call validators.
    pub inline_refs: bool,
    /// Set `"additionalProperties": false` on generated object schemas (default: `true`).
    pub disallow_additional_properties: bool,
}

impl Default for JsonSchemaOptions {
    fn default() -> Self {
        Self {
            include_meta_schema: true,
            use_proto_names: false,
            allow_int64_strings: true,
            require_explicit_fields: false,
            required_fields: BTreeSet::new(),
            projection_mask: None,
            inline_refs: false,
            disallow_additional_properties: true,
        }
    }
}

impl JsonSchemaOptions {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn include_meta_schema(mut self, enable: bool) -> Self {
        self.include_meta_schema = enable;
        self
    }

    #[must_use]
    pub fn use_proto_names(mut self, enable: bool) -> Self {
        self.use_proto_names = enable;
        self
    }

    #[must_use]
    pub fn allow_int64_strings(mut self, enable: bool) -> Self {
        self.allow_int64_strings = enable;
        self
    }

    #[must_use]
    pub fn require_explicit_fields(mut self, enable: bool) -> Self {
        self.require_explicit_fields = enable;
        self
    }

    #[must_use]
    pub fn require_field(mut self, name: impl Into<String>) -> Self {
        self.required_fields.insert(name.into());
        self
    }

    #[must_use]
    pub fn require_fields<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_fields
            .extend(names.into_iter().map(Into::into));
        self
    }

    #[must_use]
    pub fn with_projection_mask(mut self, mask: ProjectionMask) -> Self {
        self.projection_mask = Some(mask);
        self
    }

    #[must_use]
    pub fn inline_refs(mut self, enable: bool) -> Self {
        self.inline_refs = enable;
        self
    }

    #[must_use]
    pub fn disallow_additional_properties(mut self, disallow: bool) -> Self {
        self.disallow_additional_properties = disallow;
        self
    }
}

/// Extracted `.proto` doc comments covering messages, fields, enums, enum values, services, and
/// RPC methods.
#[derive(Clone, Debug, Default)]
pub struct SourceComments {
    by_target: BTreeMap<(String, Option<u32>), String>,
    services: BTreeMap<String, String>,
    methods: BTreeMap<(String, String), String>,
    enums: BTreeMap<String, String>,
    enum_values: BTreeMap<(String, i32), String>,
}

impl SourceComments {
    /// Extract leading/trailing comments from raw `FileDescriptorSet` bytes compiled with
    /// `--include_source_info`.
    pub fn from_fds_bytes(fds_bytes: &[u8]) -> Result<Self, JsonError> {
        let fds = FileDescriptorSet::decode_from_slice(fds_bytes)
            .map_err(|e| JsonError::Tree(format!("failed to decode FileDescriptorSet: {e}")))?;
        let mut out = Self::default();
        for file in &fds.file {
            let Some(sci) = file.source_code_info.as_option() else {
                continue;
            };
            let mut loc_comments: BTreeMap<Vec<i32>, String> = BTreeMap::new();
            for loc in &sci.location {
                let raw = loc
                    .leading_comments
                    .as_deref()
                    .or(loc.trailing_comments.as_deref())
                    .unwrap_or("");
                let cleaned = clean_proto_comment(raw);
                if !cleaned.is_empty() {
                    loc_comments.insert(loc.path.clone(), cleaned);
                }
            }
            let pkg = file.package.as_deref().unwrap_or("");
            for (idx, msg) in file.message_type.iter().enumerate() {
                let mut path = vec![4, idx as i32];
                collect_message_comments(pkg, msg, &mut path, &loc_comments, &mut out);
            }
            for (idx, en) in file.enum_type.iter().enumerate() {
                let mut path = vec![5, idx as i32];
                collect_enum_comments(pkg, en, &mut path, &loc_comments, &mut out);
            }
            for (idx, svc) in file.service.iter().enumerate() {
                let mut path = vec![6, idx as i32];
                collect_service_comments(pkg, svc, &mut path, &loc_comments, &mut out);
            }
        }
        Ok(out)
    }

    pub fn message_comment(&self, full_name: &str) -> Option<&str> {
        self.by_target
            .get(&(full_name.to_owned(), None))
            .map(String::as_str)
    }

    pub fn field_comment(&self, full_name: &str, field_number: u32) -> Option<&str> {
        self.by_target
            .get(&(full_name.to_owned(), Some(field_number)))
            .map(String::as_str)
    }

    pub fn service_comment(&self, full_service_name: &str) -> Option<&str> {
        self.services.get(full_service_name).map(String::as_str)
    }

    pub fn method_comment(&self, full_service_name: &str, method_name: &str) -> Option<&str> {
        self.methods
            .get(&(full_service_name.to_owned(), method_name.to_owned()))
            .map(String::as_str)
    }

    pub fn enum_comment(&self, full_enum_name: &str) -> Option<&str> {
        self.enums.get(full_enum_name).map(String::as_str)
    }

    pub fn enum_value_comment(&self, full_enum_name: &str, number: i32) -> Option<&str> {
        self.enum_values
            .get(&(full_enum_name.to_owned(), number))
            .map(String::as_str)
    }
}

fn qualify_name(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}.{name}")
    }
}

fn collect_message_comments(
    prefix: &str,
    msg: &DescriptorProto,
    path: &mut Vec<i32>,
    locs: &BTreeMap<Vec<i32>, String>,
    out: &mut SourceComments,
) {
    let full = qualify_name(prefix, msg.name.as_deref().unwrap_or(""));
    if let Some(c) = locs.get(path) {
        out.by_target.insert((full.clone(), None), c.clone());
    }
    for (f_idx, f) in msg.field.iter().enumerate() {
        if let Some(num) = f.number {
            path.push(2);
            path.push(f_idx as i32);
            if let Some(c) = locs.get(path) {
                out.by_target
                    .insert((full.clone(), Some(num as u32)), c.clone());
            }
            path.pop();
            path.pop();
        }
    }
    for (n_idx, nested) in msg.nested_type.iter().enumerate() {
        path.push(3);
        path.push(n_idx as i32);
        collect_message_comments(&full, nested, path, locs, out);
        path.pop();
        path.pop();
    }
    for (e_idx, en) in msg.enum_type.iter().enumerate() {
        path.push(4);
        path.push(e_idx as i32);
        collect_enum_comments(&full, en, path, locs, out);
        path.pop();
        path.pop();
    }
}

fn collect_enum_comments(
    prefix: &str,
    en: &EnumDescriptorProto,
    path: &mut Vec<i32>,
    locs: &BTreeMap<Vec<i32>, String>,
    out: &mut SourceComments,
) {
    let full = qualify_name(prefix, en.name.as_deref().unwrap_or(""));
    if let Some(c) = locs.get(path) {
        out.enums.insert(full.clone(), c.clone());
    }
    for (v_idx, v) in en.value.iter().enumerate() {
        if let Some(num) = v.number {
            path.push(2);
            path.push(v_idx as i32);
            if let Some(c) = locs.get(path) {
                out.enum_values.insert((full.clone(), num), c.clone());
            }
            path.pop();
            path.pop();
        }
    }
}

fn collect_service_comments(
    prefix: &str,
    svc: &ServiceDescriptorProto,
    path: &mut Vec<i32>,
    locs: &BTreeMap<Vec<i32>, String>,
    out: &mut SourceComments,
) {
    let full = qualify_name(prefix, svc.name.as_deref().unwrap_or(""));
    if let Some(c) = locs.get(path) {
        out.services.insert(full.clone(), c.clone());
    }
    for (m_idx, m) in svc.method.iter().enumerate() {
        if let Some(mname) = m.name.as_deref() {
            path.push(2);
            path.push(m_idx as i32);
            if let Some(c) = locs.get(path) {
                out.methods
                    .insert((full.clone(), mname.to_owned()), c.clone());
            }
            path.pop();
            path.pop();
        }
    }
}

fn clean_proto_comment(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Generate a Draft 2020-12 JSON Schema [`JsonValue`] for `desc`.
pub fn message_to_json_schema(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    opts: &JsonSchemaOptions,
) -> Result<JsonValue, JsonError> {
    message_to_json_schema_with_comments(pool, desc, &SourceComments::default(), opts)
}

/// Generate a Draft 2020-12 JSON Schema [`JsonValue`] for `desc`, enriching messages and fields
/// with `"description"` annotations extracted from `fds_bytes`.
pub fn message_to_json_schema_with_fds(
    pool: &DescriptorPool,
    fds_bytes: &[u8],
    desc: &MessageDescriptor,
    opts: &JsonSchemaOptions,
) -> Result<JsonValue, JsonError> {
    let comments = SourceComments::from_fds_bytes(fds_bytes)?;
    message_to_json_schema_with_comments(pool, desc, &comments, opts)
}

/// Generate a Draft 2020-12 JSON Schema [`JsonValue`] for `desc` using pre-extracted comments.
pub fn message_to_json_schema_with_comments(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    comments: &SourceComments,
    opts: &JsonSchemaOptions,
) -> Result<JsonValue, JsonError> {
    let mut defs: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut active_stack: BTreeSet<String> = BTreeSet::new();
    let root_name = desc.full_name();
    visited.insert(root_name.to_owned());
    active_stack.insert(root_name.to_owned());

    let mut root = build_message_object(
        pool,
        desc,
        root_name,
        comments,
        opts,
        opts.projection_mask.as_ref(),
        true,
        &mut defs,
        &mut visited,
        &mut active_stack,
    );

    if opts.include_meta_schema {
        root.insert(
            "$schema".into(),
            JsonValue::String("https://json-schema.org/draft/2020-12/schema".into()),
        );
    }
    if !defs.is_empty() {
        root.insert("$defs".into(), JsonValue::Object(defs));
    }
    Ok(JsonValue::Object(root))
}

/// Render a Draft 2020-12 JSON Schema for `desc` as compact UTF-8 JSON.
pub fn message_to_json_schema_string(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    opts: &JsonSchemaOptions,
) -> Result<String, JsonError> {
    Ok(encode_json_value(&message_to_json_schema(
        pool, desc, opts,
    )?))
}

/// Render a Draft 2020-12 JSON Schema for `desc` with comments from `fds_bytes` as compact JSON.
pub fn message_to_json_schema_string_with_fds(
    pool: &DescriptorPool,
    fds_bytes: &[u8],
    desc: &MessageDescriptor,
    opts: &JsonSchemaOptions,
) -> Result<String, JsonError> {
    Ok(encode_json_value(&message_to_json_schema_with_fds(
        pool, fds_bytes, desc, opts,
    )?))
}

fn build_wkt_schema(
    full_name: &str,
    opts: &JsonSchemaOptions,
) -> Option<BTreeMap<String, JsonValue>> {
    let mut obj = BTreeMap::new();
    match full_name {
        "google.protobuf.Value" => {
            obj.insert(
                "description".into(),
                JsonValue::String("Any JSON value".into()),
            );
            Some(obj)
        }
        "google.protobuf.Struct" => {
            obj.insert("type".into(), JsonValue::String("object".into()));
            Some(obj)
        }
        "google.protobuf.ListValue" => {
            obj.insert("type".into(), JsonValue::String("array".into()));
            Some(obj)
        }
        "google.protobuf.Empty" => {
            obj.insert("type".into(), JsonValue::String("object".into()));
            obj.insert("additionalProperties".into(), JsonValue::Bool(false));
            Some(obj)
        }
        "google.protobuf.Timestamp" => {
            obj.insert("type".into(), JsonValue::String("string".into()));
            obj.insert("format".into(), JsonValue::String("date-time".into()));
            Some(obj)
        }
        "google.protobuf.Duration" => {
            obj.insert("type".into(), JsonValue::String("string".into()));
            obj.insert(
                "pattern".into(),
                JsonValue::String(r"^-?[0-9]+(\.[0-9]{1,9})?s$".into()),
            );
            Some(obj)
        }
        "google.protobuf.FieldMask" => {
            obj.insert("type".into(), JsonValue::String("string".into()));
            Some(obj)
        }
        "google.protobuf.Any" => {
            obj.insert("type".into(), JsonValue::String("object".into()));
            let mut type_prop = BTreeMap::new();
            type_prop.insert("type".into(), JsonValue::String("string".into()));
            let mut props = BTreeMap::new();
            props.insert("@type".into(), JsonValue::Object(type_prop));
            obj.insert("properties".into(), JsonValue::Object(props));
            obj.insert(
                "required".into(),
                JsonValue::Array(vec![JsonValue::String("@type".into())]),
            );
            obj.insert("additionalProperties".into(), JsonValue::Bool(true));
            Some(obj)
        }
        "google.protobuf.DoubleValue" => match build_scalar_schema(ScalarType::Double, opts) {
            JsonValue::Object(m) => Some(m),
            _ => None,
        },
        "google.protobuf.FloatValue" => match build_scalar_schema(ScalarType::Float, opts) {
            JsonValue::Object(m) => Some(m),
            _ => None,
        },
        "google.protobuf.Int64Value" => match build_scalar_schema(ScalarType::Int64, opts) {
            JsonValue::Object(m) => Some(m),
            _ => None,
        },
        "google.protobuf.UInt64Value" => match build_scalar_schema(ScalarType::Uint64, opts) {
            JsonValue::Object(m) => Some(m),
            _ => None,
        },
        "google.protobuf.Int32Value" => match build_scalar_schema(ScalarType::Int32, opts) {
            JsonValue::Object(m) => Some(m),
            _ => None,
        },
        "google.protobuf.UInt32Value" => match build_scalar_schema(ScalarType::Uint32, opts) {
            JsonValue::Object(m) => Some(m),
            _ => None,
        },
        "google.protobuf.BoolValue" => match build_scalar_schema(ScalarType::Bool, opts) {
            JsonValue::Object(m) => Some(m),
            _ => None,
        },
        "google.protobuf.StringValue" => match build_scalar_schema(ScalarType::String, opts) {
            JsonValue::Object(m) => Some(m),
            _ => None,
        },
        "google.protobuf.BytesValue" => match build_scalar_schema(ScalarType::Bytes, opts) {
            JsonValue::Object(m) => Some(m),
            _ => None,
        },
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_message_object(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    root_name: &str,
    comments: &SourceComments,
    opts: &JsonSchemaOptions,
    mask: Option<&ProjectionMask>,
    is_root: bool,
    defs: &mut BTreeMap<String, JsonValue>,
    visited: &mut BTreeSet<String>,
    active_stack: &mut BTreeSet<String>,
) -> BTreeMap<String, JsonValue> {
    if let Some(wkt) = build_wkt_schema(desc.full_name(), opts) {
        return wkt;
    }

    let mut obj = BTreeMap::new();
    obj.insert(
        "title".into(),
        JsonValue::String(desc.full_name().to_owned()),
    );
    if let Some(doc) = comments.message_comment(desc.full_name()) {
        obj.insert("description".into(), JsonValue::String(doc.to_owned()));
    }
    obj.insert("type".into(), JsonValue::String("object".into()));

    let mut props: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut required: Vec<JsonValue> = Vec::new();
    let mut real_oneofs: BTreeMap<u16, Vec<String>> = BTreeMap::new();

    for fd in desc.fields() {
        let sub_mask = if let Some(m) = mask {
            if !m.contains(fd.number()) {
                continue;
            }
            m.sub_mask(fd.number())
        } else {
            None
        };

        let key_name = if opts.use_proto_names {
            fd.name().to_owned()
        } else {
            fd.json_name().to_owned()
        };

        let mut field_schema = build_field_schema(
            pool,
            fd,
            root_name,
            comments,
            opts,
            sub_mask,
            defs,
            visited,
            active_stack,
        );
        if let Some(doc) = comments.field_comment(desc.full_name(), fd.number())
            && let JsonValue::Object(ref mut m) = field_schema
        {
            m.insert("description".into(), JsonValue::String(doc.to_owned()));
        }
        props.insert(key_name.clone(), field_schema);

        let explicitly_required = is_root
            && (opts.required_fields.contains(fd.name())
                || opts.required_fields.contains(fd.json_name()));

        if let Some(oi) = fd
            .oneof_index()
            .filter(|&oi| !desc.oneofs()[oi as usize].is_synthetic())
        {
            real_oneofs.entry(oi).or_default().push(key_name);
        } else if explicitly_required
            || fd.presence() == FieldPresence::LegacyRequired
            || (opts.require_explicit_fields && fd.presence() == FieldPresence::Explicit)
        {
            required.push(JsonValue::String(key_name));
        }
    }

    obj.insert("properties".into(), JsonValue::Object(props));
    if !required.is_empty() {
        obj.insert("required".into(), JsonValue::Array(required));
    }
    if opts.disallow_additional_properties {
        obj.insert("additionalProperties".into(), JsonValue::Bool(false));
    }

    // Encode mutual exclusivity for real `oneof` groups (`not` any pair simultaneously present).
    if !real_oneofs.is_empty() {
        let mut all_of = Vec::new();
        for arm_names in real_oneofs.values() {
            for i in 0..arm_names.len() {
                for j in (i + 1)..arm_names.len() {
                    let mut pair = BTreeMap::new();
                    pair.insert(
                        "required".into(),
                        JsonValue::Array(vec![
                            JsonValue::String(arm_names[i].clone()),
                            JsonValue::String(arm_names[j].clone()),
                        ]),
                    );
                    let mut not_obj = BTreeMap::new();
                    not_obj.insert("not".into(), JsonValue::Object(pair));
                    all_of.push(JsonValue::Object(not_obj));
                }
            }
        }
        if !all_of.is_empty() {
            obj.insert("allOf".into(), JsonValue::Array(all_of));
        }
    }

    obj
}

#[allow(clippy::too_many_arguments)]
fn build_field_schema(
    pool: &DescriptorPool,
    fd: &FieldDescriptor,
    root_name: &str,
    comments: &SourceComments,
    opts: &JsonSchemaOptions,
    sub_mask: Option<&ProjectionMask>,
    defs: &mut BTreeMap<String, JsonValue>,
    visited: &mut BTreeSet<String>,
    active_stack: &mut BTreeSet<String>,
) -> JsonValue {
    match fd.kind() {
        FieldKind::Singular(sk) => build_singular_schema(
            pool,
            sk,
            root_name,
            comments,
            opts,
            sub_mask,
            defs,
            visited,
            active_stack,
        ),
        FieldKind::List(elem) => {
            let mut arr = BTreeMap::new();
            arr.insert("type".into(), JsonValue::String("array".into()));
            arr.insert(
                "items".into(),
                build_singular_schema(
                    pool,
                    elem,
                    root_name,
                    comments,
                    opts,
                    sub_mask,
                    defs,
                    visited,
                    active_stack,
                ),
            );
            JsonValue::Object(arr)
        }
        FieldKind::Map { value, .. } => {
            let mut map = BTreeMap::new();
            map.insert("type".into(), JsonValue::String("object".into()));
            map.insert(
                "additionalProperties".into(),
                build_singular_schema(
                    pool,
                    value,
                    root_name,
                    comments,
                    opts,
                    sub_mask,
                    defs,
                    visited,
                    active_stack,
                ),
            );
            JsonValue::Object(map)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_singular_schema(
    pool: &DescriptorPool,
    kind: SingularKind,
    root_name: &str,
    comments: &SourceComments,
    opts: &JsonSchemaOptions,
    sub_mask: Option<&ProjectionMask>,
    defs: &mut BTreeMap<String, JsonValue>,
    visited: &mut BTreeSet<String>,
    active_stack: &mut BTreeSet<String>,
) -> JsonValue {
    match kind {
        SingularKind::Scalar(st) => build_scalar_schema(st, opts),
        SingularKind::Enum(eidx) => {
            let edesc = pool.enumeration(eidx);
            let mut obj = BTreeMap::new();
            if let Some(doc) = comments.enum_comment(edesc.full_name()) {
                obj.insert("description".into(), JsonValue::String(doc.to_owned()));
            }
            obj.insert("type".into(), JsonValue::String("string".into()));
            obj.insert(
                "enum".into(),
                JsonValue::Array(
                    edesc
                        .values()
                        .iter()
                        .map(|v| JsonValue::String(v.name().to_owned()))
                        .collect(),
                ),
            );
            JsonValue::Object(obj)
        }
        SingularKind::Message(midx) => {
            let mdesc = pool.message(midx);
            if mdesc.full_name() == "google.protobuf.Value" {
                return JsonValue::Object(BTreeMap::new());
            }
            if let Some(wkt) = build_wkt_schema(mdesc.full_name(), opts) {
                return JsonValue::Object(wkt);
            }
            let def_name = mdesc.full_name();
            if def_name == root_name && sub_mask.is_none() {
                let mut r = BTreeMap::new();
                r.insert("$ref".into(), JsonValue::String("#".into()));
                return JsonValue::Object(r);
            }
            let def_owned = def_name.to_owned();

            // Inline nested schema when masked (so different sub-masks never collide in `$defs`)
            // or when `opts.inline_refs` is enabled and no recursion cycle is active.
            if (sub_mask.is_some() || opts.inline_refs) && !active_stack.contains(&def_owned) {
                active_stack.insert(def_owned.clone());
                let nested = build_message_object(
                    pool,
                    mdesc,
                    root_name,
                    comments,
                    opts,
                    sub_mask,
                    false,
                    defs,
                    visited,
                    active_stack,
                );
                active_stack.remove(&def_owned);
                return JsonValue::Object(nested);
            }

            if visited.insert(def_owned.clone()) {
                active_stack.insert(def_owned.clone());
                let nested = build_message_object(
                    pool,
                    mdesc,
                    root_name,
                    comments,
                    opts,
                    None,
                    false,
                    defs,
                    visited,
                    active_stack,
                );
                active_stack.remove(&def_owned);
                defs.insert(def_owned.clone(), JsonValue::Object(nested));
            }
            let mut r = BTreeMap::new();
            r.insert(
                "$ref".into(),
                JsonValue::String(format!("#/$defs/{def_owned}")),
            );
            JsonValue::Object(r)
        }
    }
}

fn build_scalar_schema(st: ScalarType, opts: &JsonSchemaOptions) -> JsonValue {
    let mut obj = BTreeMap::new();
    match st {
        ScalarType::Bool => {
            obj.insert("type".into(), JsonValue::String("boolean".into()));
        }
        ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32 => {
            obj.insert("type".into(), JsonValue::String("integer".into()));
            obj.insert("minimum".into(), JsonValue::Number(i32::MIN.to_string()));
            obj.insert("maximum".into(), JsonValue::Number(i32::MAX.to_string()));
        }
        ScalarType::Uint32 | ScalarType::Fixed32 => {
            obj.insert("type".into(), JsonValue::String("integer".into()));
            obj.insert("minimum".into(), JsonValue::Number("0".into()));
            obj.insert("maximum".into(), JsonValue::Number(u32::MAX.to_string()));
        }
        ScalarType::Int64
        | ScalarType::Sint64
        | ScalarType::Sfixed64
        | ScalarType::Uint64
        | ScalarType::Fixed64 => {
            if opts.allow_int64_strings {
                let mut int_arm = BTreeMap::new();
                int_arm.insert("type".into(), JsonValue::String("integer".into()));
                let mut str_arm = BTreeMap::new();
                str_arm.insert("type".into(), JsonValue::String("string".into()));
                obj.insert(
                    "oneOf".into(),
                    JsonValue::Array(vec![JsonValue::Object(int_arm), JsonValue::Object(str_arm)]),
                );
            } else {
                obj.insert("type".into(), JsonValue::String("integer".into()));
            }
        }
        ScalarType::Float | ScalarType::Double => {
            obj.insert("type".into(), JsonValue::String("number".into()));
        }
        ScalarType::String => {
            obj.insert("type".into(), JsonValue::String("string".into()));
        }
        ScalarType::Bytes => {
            obj.insert("type".into(), JsonValue::String("string".into()));
            obj.insert("contentEncoding".into(), JsonValue::String("base64".into()));
        }
    }
    JsonValue::Object(obj)
}
