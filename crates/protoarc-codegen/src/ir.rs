// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema IR extracted from a Protobuf `FileDescriptorSet` for `protoarc-codegen`.
//!
//! Captures proto2, proto3, and Edition 2023 presence semantics, scalars, enums
//! (open vs closed), bytes, strings, nested messages, `oneof`s, repeated fields,
//! and map fields (`map<K, V>`) matching `buffa-build`'s Rust naming conventions.

use std::collections::{BTreeMap, HashMap};

use buffa_descriptor::generated::descriptor::feature_set::FieldPresence;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
};

use crate::CodegenError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarKindIr {
    Bool,
    Int32,
    Int64,
    Uint32,
    Uint64,
    Sint32,
    Sint64,
    Fixed32,
    Fixed64,
    Sfixed32,
    Sfixed64,
    Float,
    Double,
}

impl ScalarKindIr {
    pub fn rust_type(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Int32 | Self::Sint32 | Self::Sfixed32 => "i32",
            Self::Int64 | Self::Sint64 | Self::Sfixed64 => "i64",
            Self::Uint32 | Self::Fixed32 => "u32",
            Self::Uint64 | Self::Fixed64 => "u64",
            Self::Float => "f32",
            Self::Double => "f64",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldTypeIr {
    Scalar(ScalarKindIr),
    String,
    Bytes,
    Enum {
        rust_path: String,
        is_open: bool,
    },
    Message {
        full_name: String,
        rust_path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldKindIr {
    Singular {
        ty: FieldTypeIr,
        explicit_presence: bool,
    },
    Repeated {
        elem: FieldTypeIr,
    },
    Map {
        key: FieldTypeIr,
        value: FieldTypeIr,
    },
}

#[derive(Debug, Clone)]
pub struct FieldIr {
    pub proto_name: String,
    pub rust_name: String,
    pub pascal_name: String,
    pub number: u32,
    pub kind: FieldKindIr,
    pub oneof_index: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct OneofIr {
    pub proto_name: String,
    pub rust_name: String,
    pub pascal_name: String,
    pub enum_rust_path: String,
    pub variants: Vec<OneofVariantIr>,
}

#[derive(Debug, Clone)]
pub struct OneofVariantIr {
    pub field_number: u32,
    pub rust_variant: String,
    pub ty: FieldTypeIr,
}

#[derive(Debug, Clone)]
pub struct MessageIr {
    pub full_name: String,
    pub rust_path: String,
    pub rust_ident: String,
    pub fields: Vec<FieldIr>,
    pub oneofs: Vec<OneofIr>,
}

/// Extracted schema IR across all selected messages in a `FileDescriptorSet`.
#[derive(Debug, Clone, Default)]
pub struct SchemaIr {
    pub messages: Vec<MessageIr>,
}

struct TypeIndex {
    /// `.pkg.Msg` -> Rust path relative to `module_root`.
    rust_paths: HashMap<String, String>,
    /// `.pkg.Msg.Entry` -> `(key_field, value_field)` for synthetic map entries.
    map_entries: HashMap<String, (FieldDescriptorProto, FieldDescriptorProto)>,
    /// `.pkg.Enum` -> `is_open` (proto3 / edition open enum).
    open_enums: HashMap<String, bool>,
}

impl SchemaIr {
    pub fn from_descriptor_set(
        fds: &FileDescriptorSet,
        packages: &[String],
        messages: &[String],
        module_root: &str,
    ) -> Result<Self, CodegenError> {
        let mut index = TypeIndex {
            rust_paths: HashMap::new(),
            map_entries: HashMap::new(),
            open_enums: HashMap::new(),
        };

        for file in &fds.file {
            let pkg = file.package.as_deref().unwrap_or("");
            let pkg_prefix = if pkg.is_empty() {
                String::new()
            } else {
                format!(".{pkg}")
            };
            let mod_prefix = if pkg.is_empty() {
                module_root.to_string()
            } else {
                let segs: Vec<String> = pkg.split('.').map(escape_rust_ident).collect();
                if module_root.is_empty() {
                    segs.join("::")
                } else {
                    format!("{module_root}::{}", segs.join("::"))
                }
            };
            let is_open_default = is_open_enum_file(file);
            for en in &file.enum_type {
                let name = en.name.as_deref().unwrap_or("");
                let fq = format!("{pkg_prefix}.{name}");
                let rp = if mod_prefix.is_empty() {
                    to_pascal_case(name)
                } else {
                    format!("{mod_prefix}::{}", to_pascal_case(name))
                };
                index.rust_paths.insert(fq.clone(), rp);
                index.open_enums.insert(fq, is_open_default);
            }
            for msg in &file.message_type {
                index_message(&pkg_prefix, &mod_prefix, msg, is_open_default, &mut index);
            }
        }

        let mut out = Vec::new();
        for file in &fds.file {
            let pkg = file.package.as_deref().unwrap_or("");
            if !packages.is_empty() && !packages.iter().any(|p| p == pkg) {
                continue;
            }
            let pkg_prefix = if pkg.is_empty() {
                String::new()
            } else {
                format!(".{pkg}")
            };
            let mod_prefix = if pkg.is_empty() {
                module_root.to_string()
            } else {
                let segs: Vec<String> = pkg.split('.').map(escape_rust_ident).collect();
                if module_root.is_empty() {
                    segs.join("::")
                } else {
                    format!("{module_root}::{}", segs.join("::"))
                }
            };
            let default_explicit = is_explicit_presence_file(file);
            for msg in &file.message_type {
                collect_messages(
                    &pkg_prefix,
                    &mod_prefix,
                    msg,
                    default_explicit,
                    messages,
                    &index,
                    &mut out,
                )?;
            }
        }

        Ok(SchemaIr { messages: out })
    }
}

fn is_open_enum_file(file: &FileDescriptorProto) -> bool {
    match file.syntax.as_deref() {
        Some("proto2") => false,
        Some("editions") => file
            .edition
            .map(|e| e != Edition::EDITION_PROTO2)
            .unwrap_or(true),
        _ => true, // proto3 default
    }
}

fn is_explicit_presence_file(file: &FileDescriptorProto) -> bool {
    if let Some(opts) = file.options.as_option()
        && let Some(feats) = opts.features.as_option()
        && let Some(fp) = feats.field_presence
    {
        return fp == FieldPresence::EXPLICIT;
    }
    match file.syntax.as_deref() {
        Some("proto2") => true,
        Some("editions") => true, // Edition 2023 defaults to EXPLICIT presence
        _ => false,               // proto3 defaults to IMPLICIT presence
    }
}

fn index_message(
    pkg_prefix: &str,
    mod_prefix: &str,
    msg: &DescriptorProto,
    is_open_default: bool,
    index: &mut TypeIndex,
) {
    let name = msg.name.as_deref().unwrap_or("");
    let fq = format!("{pkg_prefix}.{name}");
    let rust_ident = to_pascal_case(name);
    let rust_path = if mod_prefix.is_empty() {
        rust_ident.clone()
    } else {
        format!("{mod_prefix}::{rust_ident}")
    };

    if msg
        .options
        .as_option()
        .and_then(|o| o.map_entry)
        .unwrap_or(false)
    {
        let key_f = msg.field.iter().find(|f| f.number == Some(1)).cloned();
        let val_f = msg.field.iter().find(|f| f.number == Some(2)).cloned();
        if let (Some(k), Some(v)) = (key_f, val_f) {
            index.map_entries.insert(fq.clone(), (k, v));
        }
        return;
    }

    index.rust_paths.insert(fq.clone(), rust_path);

    let sub_mod = if mod_prefix.is_empty() {
        to_snake_case(name)
    } else {
        format!("{mod_prefix}::{}", to_snake_case(name))
    };
    for en in &msg.enum_type {
        let ename = en.name.as_deref().unwrap_or("");
        let efq = format!("{fq}.{ename}");
        index
            .rust_paths
            .insert(efq.clone(), format!("{sub_mod}::{}", to_pascal_case(ename)));
        index.open_enums.insert(efq, is_open_default);
    }
    for nested in &msg.nested_type {
        index_message(&fq, &sub_mod, nested, is_open_default, index);
    }
}

fn collect_messages(
    pkg_prefix: &str,
    mod_prefix: &str,
    msg: &DescriptorProto,
    default_explicit: bool,
    filter_messages: &[String],
    index: &TypeIndex,
    out: &mut Vec<MessageIr>,
) -> Result<(), CodegenError> {
    if msg
        .options
        .as_option()
        .and_then(|o| o.map_entry)
        .unwrap_or(false)
    {
        return Ok(());
    }

    let name = msg.name.as_deref().unwrap_or("");
    let fq = format!("{pkg_prefix}.{name}");
    let full_name = fq.trim_start_matches('.').to_string();
    let rust_ident = to_pascal_case(name);
    let rust_path = index
        .rust_paths
        .get(&fq)
        .cloned()
        .unwrap_or_else(|| rust_ident.clone());
    let sub_mod = if mod_prefix.is_empty() {
        to_snake_case(name)
    } else {
        format!("{mod_prefix}::{}", to_snake_case(name))
    };

    let selected =
        filter_messages.is_empty() || filter_messages.iter().any(|m| m == &full_name || m == name);

    if selected {
        let mut fields = Vec::new();
        let mut oneof_buckets: BTreeMap<usize, Vec<OneofVariantIr>> = BTreeMap::new();

        for f in &msg.field {
            let fname = f.name.as_deref().unwrap_or("");
            let fnum = f.number.unwrap_or(0) as u32;
            let is_proto3_opt = f.proto3_optional.unwrap_or(false);
            let real_oneof = if is_proto3_opt {
                None
            } else {
                f.oneof_index.map(|i| i as usize)
            };

            if let Some(oi) = real_oneof {
                let ty = resolve_field_type(f, &full_name, index)?;
                oneof_buckets.entry(oi).or_default().push(OneofVariantIr {
                    field_number: fnum,
                    rust_variant: to_pascal_case(fname),
                    ty,
                });
                continue;
            }

            let label = f.label.unwrap_or(Label::LABEL_OPTIONAL);
            let kind = if label == Label::LABEL_REPEATED {
                if let Some(tname) = f.type_name.as_deref()
                    && let Some((kf, vf)) = index.map_entries.get(tname)
                {
                    FieldKindIr::Map {
                        key: resolve_field_type(kf, &full_name, index)?,
                        value: resolve_field_type(vf, &full_name, index)?,
                    }
                } else {
                    FieldKindIr::Repeated {
                        elem: resolve_field_type(f, &full_name, index)?,
                    }
                }
            } else {
                let ty = resolve_field_type(f, &full_name, index)?;
                let explicit_presence = is_proto3_opt
                    || matches!(ty, FieldTypeIr::Message { .. })
                    || field_explicit_presence(f, default_explicit);
                FieldKindIr::Singular {
                    ty,
                    explicit_presence,
                }
            };

            fields.push(FieldIr {
                proto_name: fname.to_string(),
                rust_name: escape_rust_ident(&to_snake_case(fname)),
                pascal_name: to_pascal_case(fname),
                number: fnum,
                kind,
                oneof_index: None,
            });
        }

        let mut oneofs = Vec::new();
        for (oi, variants) in oneof_buckets {
            if let Some(decl) = msg.oneof_decl.get(oi) {
                let oname = decl.name.as_deref().unwrap_or("");
                let opasc = to_pascal_case(oname);
                oneofs.push(OneofIr {
                    proto_name: oname.to_string(),
                    rust_name: escape_rust_ident(&to_snake_case(oname)),
                    pascal_name: opasc.clone(),
                    enum_rust_path: format!("{sub_mod}::{opasc}"),
                    variants,
                });
            }
        }

        out.push(MessageIr {
            full_name,
            rust_path,
            rust_ident,
            fields,
            oneofs,
        });
    }

    for nested in &msg.nested_type {
        collect_messages(
            &fq,
            &sub_mod,
            nested,
            default_explicit,
            filter_messages,
            index,
            out,
        )?;
    }
    Ok(())
}

fn field_explicit_presence(f: &FieldDescriptorProto, default_explicit: bool) -> bool {
    if let Some(opts) = f.options.as_option()
        && let Some(feats) = opts.features.as_option()
        && let Some(fp) = feats.field_presence
    {
        return fp == FieldPresence::EXPLICIT;
    }
    default_explicit
}

fn resolve_field_type(
    f: &FieldDescriptorProto,
    msg_name: &str,
    index: &TypeIndex,
) -> Result<FieldTypeIr, CodegenError> {
    let ftype = f.r#type.ok_or_else(|| CodegenError::UnsupportedField {
        message: msg_name.to_string(),
        field: f.name.clone().unwrap_or_default(),
        detail: "missing field type".into(),
    })?;
    match ftype {
        Type::TYPE_BOOL => Ok(FieldTypeIr::Scalar(ScalarKindIr::Bool)),
        Type::TYPE_INT32 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Int32)),
        Type::TYPE_INT64 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Int64)),
        Type::TYPE_UINT32 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Uint32)),
        Type::TYPE_UINT64 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Uint64)),
        Type::TYPE_SINT32 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Sint32)),
        Type::TYPE_SINT64 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Sint64)),
        Type::TYPE_FIXED32 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Fixed32)),
        Type::TYPE_FIXED64 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Fixed64)),
        Type::TYPE_SFIXED32 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Sfixed32)),
        Type::TYPE_SFIXED64 => Ok(FieldTypeIr::Scalar(ScalarKindIr::Sfixed64)),
        Type::TYPE_FLOAT => Ok(FieldTypeIr::Scalar(ScalarKindIr::Float)),
        Type::TYPE_DOUBLE => Ok(FieldTypeIr::Scalar(ScalarKindIr::Double)),
        Type::TYPE_STRING => Ok(FieldTypeIr::String),
        Type::TYPE_BYTES => Ok(FieldTypeIr::Bytes),
        Type::TYPE_ENUM => {
            let tname = f.type_name.as_deref().unwrap_or("");
            let rust_path = index
                .rust_paths
                .get(tname)
                .cloned()
                .ok_or_else(|| CodegenError::MissingType(tname.to_string()))?;
            let is_open = index.open_enums.get(tname).copied().unwrap_or(true);
            Ok(FieldTypeIr::Enum { rust_path, is_open })
        }
        Type::TYPE_MESSAGE => {
            let tname = f.type_name.as_deref().unwrap_or("");
            let rust_path = index
                .rust_paths
                .get(tname)
                .cloned()
                .ok_or_else(|| CodegenError::MissingType(tname.to_string()))?;
            Ok(FieldTypeIr::Message {
                full_name: tname.trim_start_matches('.').to_string(),
                rust_path,
            })
        }
        other => Err(CodegenError::UnsupportedField {
            message: msg_name.to_string(),
            field: f.name.clone().unwrap_or_default(),
            detail: format!("unsupported protobuf field type {:?}", other),
        }),
    }
}

pub fn to_pascal_case(s: &str) -> String {
    let mut out = String::new();
    let mut cap_next = true;
    for ch in s.chars() {
        if ch == '_' || ch == '-' {
            cap_next = true;
        } else if cap_next {
            out.extend(ch.to_uppercase());
            cap_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn to_snake_case(s: &str) -> String {
    let mut out = String::new();
    let mut prev_lower = false;
    for ch in s.chars() {
        if ch.is_uppercase() {
            if prev_lower {
                out.push('_');
            }
            out.extend(ch.to_lowercase());
            prev_lower = false;
        } else {
            out.push(ch);
            prev_lower = ch.is_lowercase() || ch.is_ascii_digit();
        }
    }
    out
}

pub fn escape_rust_ident(s: &str) -> String {
    match s {
        // Path-segment keywords that rustc forbids as raw identifiers (`r#self` etc. are invalid).
        "crate" | "self" | "Self" | "super" => format!("{s}_"),
        "as" | "async" | "await" | "break" | "const" | "continue" | "dyn" | "else" | "enum"
        | "extern" | "false" | "fn" | "for" | "gen" | "if" | "impl" | "in" | "let" | "loop"
        | "match" | "mod" | "move" | "mut" | "pub" | "ref" | "return" | "static" | "struct"
        | "trait" | "true" | "type" | "unsafe" | "use" | "where" | "while" | "abstract"
        | "become" | "box" | "do" | "final" | "macro" | "override" | "priv" | "try" | "typeof"
        | "unsized" | "virtual" | "yield" => {
            format!("r#{s}")
        }
        _ => s.to_string(),
    }
}
