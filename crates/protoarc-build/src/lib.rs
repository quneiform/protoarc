//! Build-time `FileDescriptorSet` code generator emitting zero-allocation
//! [`protoarc_rule::NodeView<TreeHash>`] implementations (and helper `ProtoArcCompiled` methods)
//! alongside `buffa-build` generated structs.
//!
//! Zero proc-macros, zero `prost`, and zero runtime `buffa-reflect` dependency in generated code.
//!
//! ## Closed-enum note
//!
//! `buffa`-generated structs store open enum fields as `EnumValue<E>` and closed enum fields as
//! bare `E` (where both implement `buffa::Enumeration`). Out-of-range closed enum numbers on the
//! wire are routed by `buffa`'s decoder into `__buffa_unknown_fields`, whereas dynamic
//! `protoarc_wire::{from_wire, from_wire_compiled}` decode any varint directly into
//! `Scalar::Enum(i)`. Known closed enum values hash identically across compiled `NodeView`,
//! `from_wire`, and `from_wire_compiled`.

#![forbid(unsafe_code)]

pub mod projected;

pub use projected::{ProjectedRedactionMode, ProjectedViewSpec};

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::feature_set::FieldPresence;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
};
use thiserror::Error;

/// Errors returned during descriptor loading or Rust code generation.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum BuildError {
    #[error("neither descriptor_set path nor descriptor_set_bytes configured")]
    MissingDescriptorSet,
    #[error("failed to read descriptor set `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to decode FileDescriptorSet: {0}")]
    DecodeDescriptorSet(#[from] buffa::DecodeError),
    #[error("missing referenced message descriptor `{0}` in FileDescriptorSet")]
    MissingMessage(String),
    #[error("unsupported field `{field}` in `{message}`: {detail}")]
    UnsupportedField {
        message: String,
        field: String,
        detail: String,
    },
    #[error("OUT_DIR environment variable is not set and no out_file specified")]
    MissingOutDir,
}

/// Code generator configuration matching `buffa-build` generated module/struct conventions.
#[derive(Debug, Clone)]
pub struct Config {
    descriptor_set_path: Option<PathBuf>,
    descriptor_set_bytes: Option<Vec<u8>>,
    packages: Vec<String>,
    messages: Vec<String>,
    module_root: String,
    extern_paths: Vec<(String, String)>,
    out_file: Option<PathBuf>,
    projected_views: Vec<ProjectedViewSpec>,
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

impl Config {
    /// Create a default configuration targeting `crate::proto_gen` with built-in
    /// `.google.protobuf` mapped to `::buffa_types::google::protobuf`.
    pub fn new() -> Self {
        Self {
            descriptor_set_path: None,
            descriptor_set_bytes: None,
            packages: Vec::new(),
            messages: Vec::new(),
            module_root: "crate::proto_gen".to_owned(),
            extern_paths: vec![(
                ".google.protobuf".to_owned(),
                "::buffa_types::google::protobuf".to_owned(),
            )],
            out_file: None,
            projected_views: Vec::new(),
        }
    }

    /// Path to a binary `FileDescriptorSet` produced by `protoc --descriptor_set_out=...`.
    pub fn descriptor_set(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.descriptor_set_path = Some(path.as_ref().to_path_buf());
        self
    }

    /// Raw binary `FileDescriptorSet` bytes (alternative to [`Config::descriptor_set`]).
    pub fn descriptor_set_bytes(&mut self, bytes: Vec<u8>) -> &mut Self {
        self.descriptor_set_bytes = Some(bytes);
        self
    }

    /// Only emit implementations for messages in the listed protobuf packages (e.g. `"qune.core"`).
    /// Also automatically includes any transitive local messages referenced by fields.
    pub fn packages(&mut self, pkgs: &[&str]) -> &mut Self {
        self.packages.extend(pkgs.iter().map(|s| (*s).to_owned()));
        self
    }

    /// Only emit implementations for the listed full message names (e.g. `"qune.core.Posit"`).
    /// Also automatically includes any transitive local messages referenced by fields.
    pub fn messages(&mut self, msgs: &[&str]) -> &mut Self {
        self.messages
            .extend(msgs.iter().map(|s| s.trim_start_matches('.').to_owned()));
        self
    }

    /// Rust module path prefix under which `buffa-build` generated modules are mounted.
    /// Defaults to `"crate::proto_gen"`.
    pub fn module_root(&mut self, root: impl Into<String>) -> &mut Self {
        self.module_root = root.into();
        self
    }

    /// Map a protobuf package or message prefix (e.g. `".google.protobuf.FieldDescriptorProto"`)
    /// to an external Rust crate path, matching `buffa_build::Config::extern_path`.
    pub fn extern_path(
        &mut self,
        proto_prefix: impl Into<String>,
        rust_path: impl Into<String>,
    ) -> &mut Self {
        let mut p = proto_prefix.into();
        if !p.starts_with('.') {
            p.insert(0, '.');
        }
        self.extern_paths.push((p, rust_path.into()));
        self
    }

    /// Explicit output `.rs` file path (defaults to `$OUT_DIR/protoarc_compiled.rs`).
    pub fn out_file(&mut self, path: impl Into<PathBuf>) -> &mut Self {
        self.out_file = Some(path.into());
        self
    }

    /// Register a mask-projected, typed non-stub view for code generation via
    /// [`Config::generate_projected_views_to_string`] / [`Config::compile_projected_views`].
    pub fn projected_view(&mut self, spec: ProjectedViewSpec) -> &mut Self {
        self.projected_views.push(spec);
        self
    }

    fn load_fds(&self) -> Result<FileDescriptorSet, BuildError> {
        let raw = if let Some(bytes) = &self.descriptor_set_bytes {
            bytes.clone()
        } else if let Some(path) = &self.descriptor_set_path {
            fs::read(path).map_err(|source| BuildError::Io {
                path: path.clone(),
                source,
            })?
        } else {
            return Err(BuildError::MissingDescriptorSet);
        };
        Ok(FileDescriptorSet::decode_from_slice(&raw)?)
    }

    /// Generate Rust source code as a `String` without writing to disk.
    pub fn generate_to_string(&self) -> Result<String, BuildError> {
        let fds = self.load_fds()?;
        generate_from_fds(self, &fds)
    }

    /// Generate typed non-stub projected views as a Rust source `String` without writing to disk.
    pub fn generate_projected_views_to_string(&self) -> Result<String, BuildError> {
        let fds = self.load_fds()?;
        projected::generate_projected_views_from_fds(self, &self.projected_views, &fds)
    }

    /// Generate typed non-stub projected views and write them to `out_file`
    /// (or `$OUT_DIR/protoarc_projected_views.rs`).
    pub fn compile_projected_views(&self) -> Result<(), BuildError> {
        let code = self.generate_projected_views_to_string()?;
        let out_path = if let Some(p) = &self.out_file {
            p.clone()
        } else {
            let out_dir = std::env::var_os("OUT_DIR").ok_or(BuildError::MissingOutDir)?;
            PathBuf::from(out_dir).join("protoarc_projected_views.rs")
        };
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|source| BuildError::Io {
                path: out_path.clone(),
                source,
            })?;
        }
        fs::write(&out_path, code).map_err(|source| BuildError::Io {
            path: out_path,
            source,
        })
    }

    /// Generate Rust code and write it to `out_file` (or `$OUT_DIR/protoarc_compiled.rs`).
    pub fn compile(&self) -> Result<(), BuildError> {
        let code = self.generate_to_string()?;
        let out_path = if let Some(p) = &self.out_file {
            p.clone()
        } else {
            let out_dir = std::env::var_os("OUT_DIR").ok_or(BuildError::MissingOutDir)?;
            PathBuf::from(out_dir).join("protoarc_compiled.rs")
        };
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|source| BuildError::Io {
                path: out_path.clone(),
                source,
            })?;
        }
        fs::write(&out_path, code).map_err(|source| BuildError::Io {
            path: out_path,
            source,
        })?;
        Ok(())
    }
}

// ── Identifier & casing helpers aligned with buffa-codegen ───────────────────

fn is_rust_keyword(name: &str) -> bool {
    matches!(
        name,
        "as" | "break"
            | "const"
            | "continue"
            | "crate"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "async"
            | "await"
            | "dyn"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "macro"
            | "override"
            | "priv"
            | "typeof"
            | "unsized"
            | "virtual"
            | "yield"
            | "try"
            | "gen"
    )
}

fn can_be_raw_ident(name: &str) -> bool {
    !matches!(name, "self" | "Self" | "super" | "crate")
}

pub(crate) fn make_field_ident(name: &str) -> String {
    if is_rust_keyword(name) {
        if can_be_raw_ident(name) {
            format!("r#{name}")
        } else {
            format!("{name}_")
        }
    } else {
        name.to_owned()
    }
}

fn escape_path_segment(seg: &str) -> String {
    if is_rust_keyword(seg) && can_be_raw_ident(seg) {
        format!("r#{seg}")
    } else {
        seg.to_owned()
    }
}

fn to_snake_case(s: &str) -> String {
    let mut result = String::with_capacity(s.len() + 4);
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            if prev.is_lowercase() || (prev.is_uppercase() && next_is_lower) {
                result.push('_');
            }
        }
        result.extend(c.to_lowercase());
    }
    result
}

pub(crate) fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                None => String::new(),
                Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
            }
        })
        .collect()
}

fn join_escaped_path(parts: &[String]) -> String {
    parts
        .iter()
        .map(|s| escape_path_segment(s))
        .collect::<Vec<_>>()
        .join("::")
}

// ── Descriptor Indexing ──────────────────────────────────────────────────────

#[derive(Clone)]
pub(crate) struct MsgEntry {
    full_name: String, // with leading '.' e.g. ".qune.core.Posit"
    package: String,
    rust_type_path: String, // e.g. "crate::proto_gen::qune::core::Posit"
    mod_path: String,       // module for nested types/oneofs of this message
    is_extern: bool,
    syntax: String,
    edition: Option<Edition>,
    file_presence: Option<FieldPresence>,
    descriptor: DescriptorProto,
}

#[derive(Clone)]
pub(crate) struct MapEntrySpec {
    key: FieldDescriptorProto,
    value: FieldDescriptorProto,
}

fn resolve_rust_type(
    config: &Config,
    package: &str,
    parent_names: &[String],
    msg_name: &str,
) -> (String, String, bool) {
    let full_name = if package.is_empty() {
        if parent_names.is_empty() {
            format!(".{msg_name}")
        } else {
            format!(".{}.{msg_name}", parent_names.join("."))
        }
    } else if parent_names.is_empty() {
        format!(".{package}.{msg_name}")
    } else {
        format!(".{package}.{}.{msg_name}", parent_names.join("."))
    };

    // Match longest extern prefix first.
    let mut best_match: Option<(&str, &str)> = None;
    for (prefix, rust_prefix) in &config.extern_paths {
        let matched = full_name == *prefix || full_name.starts_with(&format!("{prefix}."));
        if matched && best_match.is_none_or(|(bp, _)| prefix.len() > bp.len()) {
            best_match = Some((prefix.as_str(), rust_prefix.as_str()));
        }
    }

    if let Some((prefix, rust_prefix)) = best_match {
        if full_name == prefix {
            let mod_tail = escape_path_segment(&to_snake_case(msg_name));
            let base = rust_prefix
                .rsplit_once("::")
                .map_or_else(String::new, |(parent, _)| parent.to_owned());
            let mod_path = if base.is_empty() {
                mod_tail
            } else {
                format!("{base}::{mod_tail}")
            };
            return (rust_prefix.to_owned(), mod_path, true);
        }
        let remainder = full_name[prefix.len()..].trim_start_matches('.');
        let segs: Vec<&str> = remainder.split('.').collect();
        let (leaf, parents) = segs.split_last().expect("non-empty remainder");
        let mut path_parts: Vec<String> = parents
            .iter()
            .map(|p| escape_path_segment(&to_snake_case(p)))
            .collect();
        let rust_path = if path_parts.is_empty() {
            format!("{rust_prefix}::{leaf}")
        } else {
            format!("{rust_prefix}::{}::{leaf}", path_parts.join("::"))
        };
        path_parts.push(escape_path_segment(&to_snake_case(leaf)));
        let mod_path = format!("{rust_prefix}::{}", path_parts.join("::"));
        return (rust_path, mod_path, true);
    }

    let mut segs: Vec<String> = Vec::new();
    if !package.is_empty() {
        segs.extend(package.split('.').map(escape_path_segment));
    }
    for p in parent_names {
        segs.push(escape_path_segment(&to_snake_case(p)));
    }
    let root_prefix = config.module_root.trim_end_matches("::");
    let pkg_mod = if segs.is_empty() {
        root_prefix.to_owned()
    } else {
        format!("{root_prefix}::{}", join_escaped_path(&segs))
    };
    let rust_type_path = format!("{pkg_mod}::{msg_name}");
    let mod_path = format!(
        "{pkg_mod}::{}",
        escape_path_segment(&to_snake_case(msg_name))
    );
    (rust_type_path, mod_path, false)
}

pub(crate) fn collect_file_messages(
    config: &Config,
    file: &FileDescriptorProto,
    out_msgs: &mut HashMap<String, MsgEntry>,
    out_maps: &mut HashMap<String, MapEntrySpec>,
) {
    struct WalkCtx<'a> {
        config: &'a Config,
        package: &'a str,
        syntax: &'a str,
        edition: Option<Edition>,
        file_presence: Option<FieldPresence>,
        out_msgs: &'a mut HashMap<String, MsgEntry>,
        out_maps: &'a mut HashMap<String, MapEntrySpec>,
    }

    impl WalkCtx<'_> {
        fn walk(&mut self, parent_names: &[String], desc: &DescriptorProto) {
            let name = desc.name.as_deref().unwrap_or("");
            let full_name = if self.package.is_empty() {
                if parent_names.is_empty() {
                    format!(".{name}")
                } else {
                    format!(".{}.{name}", parent_names.join("."))
                }
            } else if parent_names.is_empty() {
                format!(".{}.{name}", self.package)
            } else {
                format!(".{}.{}.{name}", self.package, parent_names.join("."))
            };

            let is_map_entry = desc
                .options
                .as_option()
                .and_then(|o| o.map_entry)
                .unwrap_or(false);
            if is_map_entry {
                let key = desc.field.iter().find(|f| f.number == Some(1)).cloned();
                let val = desc.field.iter().find(|f| f.number == Some(2)).cloned();
                if let (Some(k), Some(v)) = (key, val) {
                    self.out_maps
                        .insert(full_name, MapEntrySpec { key: k, value: v });
                }
                return;
            }

            let (rust_type_path, mod_path, is_extern) =
                resolve_rust_type(self.config, self.package, parent_names, name);
            self.out_msgs.insert(
                full_name.clone(),
                MsgEntry {
                    full_name,
                    package: self.package.to_owned(),
                    rust_type_path,
                    mod_path,
                    is_extern,
                    syntax: self.syntax.to_owned(),
                    edition: self.edition,
                    file_presence: self.file_presence,
                    descriptor: desc.clone(),
                },
            );

            let mut next_parents = parent_names.to_vec();
            next_parents.push(name.to_owned());
            for nested in &desc.nested_type {
                self.walk(&next_parents, nested);
            }
        }
    }

    let package = file.package.as_deref().unwrap_or("");
    let syntax = file.syntax.as_deref().unwrap_or("proto2");
    let edition = file.edition;
    let file_presence = file
        .options
        .as_option()
        .and_then(|o| o.features.as_option())
        .and_then(|f| f.field_presence);

    let mut ctx = WalkCtx {
        config,
        package,
        syntax,
        edition,
        file_presence,
        out_msgs,
        out_maps,
    };
    for msg in &file.message_type {
        ctx.walk(&[], msg);
    }
}

fn effective_edition_presence(msg: &MsgEntry, f: &FieldDescriptorProto) -> FieldPresence {
    let f_pres = f
        .options
        .as_option()
        .and_then(|o| o.features.as_option())
        .and_then(|ft| ft.field_presence);
    let m_pres = msg
        .descriptor
        .options
        .as_option()
        .and_then(|o| o.features.as_option())
        .and_then(|ft| ft.field_presence);
    f_pres
        .or(m_pres)
        .or(msg.file_presence)
        .unwrap_or(match msg.edition {
            Some(Edition::EDITION_PROTO3) => FieldPresence::IMPLICIT,
            _ => FieldPresence::EXPLICIT,
        })
}

/// True for proto2 `required` and Editions `LEGACY_REQUIRED` non-message fields, which
/// `buffa-codegen` emits as bare field types `T` (not `Option<T>`) and always visits even when
/// equal to zero or empty.
pub(crate) fn field_is_required_scalar(msg: &MsgEntry, f: &FieldDescriptorProto) -> bool {
    if f.label == Some(Label::LABEL_REPEATED)
        || f.oneof_index.is_some()
        || f.r#type == Some(Type::TYPE_MESSAGE)
    {
        return false;
    }
    if f.label == Some(Label::LABEL_REQUIRED) {
        return true;
    }
    if msg.syntax == "proto2" || msg.syntax == "proto3" {
        return false;
    }
    matches!(
        effective_edition_presence(msg, f),
        FieldPresence::LEGACY_REQUIRED
    )
}

pub(crate) fn field_has_explicit_presence(msg: &MsgEntry, f: &FieldDescriptorProto) -> bool {
    let is_repeated = f.label == Some(Label::LABEL_REPEATED);
    if is_repeated {
        return false;
    }
    let is_msg = f.r#type == Some(Type::TYPE_MESSAGE);
    if is_msg || f.oneof_index.is_some() {
        return true;
    }
    if msg.syntax == "proto2" {
        return f.label != Some(Label::LABEL_REQUIRED);
    }
    if msg.syntax == "proto3" {
        return f.proto3_optional.unwrap_or(false);
    }
    matches!(effective_edition_presence(msg, f), FieldPresence::EXPLICIT)
}

fn mangle(name: &str) -> String {
    name.trim_start_matches('.').replace('.', "_")
}

fn scalar_ctor(ty: Type, expr: &str) -> Option<String> {
    Some(match ty {
        Type::TYPE_BOOL => format!("::protoarc_rule::Scalar::Bool(*{expr})"),
        Type::TYPE_INT32 | Type::TYPE_SINT32 | Type::TYPE_SFIXED32 => {
            format!("::protoarc_rule::Scalar::Int32(*{expr})")
        }
        Type::TYPE_INT64 | Type::TYPE_SINT64 | Type::TYPE_SFIXED64 => {
            format!("::protoarc_rule::Scalar::Int64(*{expr})")
        }
        Type::TYPE_UINT32 | Type::TYPE_FIXED32 => {
            format!("::protoarc_rule::Scalar::Uint32(*{expr})")
        }
        Type::TYPE_UINT64 | Type::TYPE_FIXED64 => {
            format!("::protoarc_rule::Scalar::Uint64(*{expr})")
        }
        Type::TYPE_FLOAT => format!("::protoarc_rule::Scalar::Float(*{expr})"),
        Type::TYPE_DOUBLE => format!("::protoarc_rule::Scalar::Double(*{expr})"),
        Type::TYPE_ENUM => {
            format!("::protoarc_rule::Scalar::Enum(({expr}).to_i32())")
        }
        _ => return None,
    })
}

fn non_default_cond(ty: Type, expr: &str) -> String {
    match ty {
        Type::TYPE_BOOL => expr.to_owned(),
        Type::TYPE_FLOAT | Type::TYPE_DOUBLE => format!("{expr}.to_bits() != 0"),
        Type::TYPE_STRING | Type::TYPE_BYTES => format!("!{expr}.is_empty()"),
        Type::TYPE_ENUM => format!("({expr}).to_i32() != 0"),
        _ => format!("{expr} != 0"),
    }
}

fn map_key_ref_expr(ty: Type, var: &str) -> Option<String> {
    Some(match ty {
        Type::TYPE_BOOL => format!("::protoarc_rule::MapKeyRef::Bool(*{var})"),
        Type::TYPE_INT32 | Type::TYPE_SINT32 | Type::TYPE_SFIXED32 => {
            format!("::protoarc_rule::MapKeyRef::Int(::core::convert::From::from(*{var}))")
        }
        Type::TYPE_INT64 | Type::TYPE_SINT64 | Type::TYPE_SFIXED64 => {
            format!("::protoarc_rule::MapKeyRef::Int(*{var})")
        }
        Type::TYPE_UINT32 | Type::TYPE_FIXED32 => {
            format!("::protoarc_rule::MapKeyRef::Uint(::core::convert::From::from(*{var}))")
        }
        Type::TYPE_UINT64 | Type::TYPE_FIXED64 => {
            format!("::protoarc_rule::MapKeyRef::Uint(*{var})")
        }
        Type::TYPE_STRING => format!("::protoarc_rule::MapKeyRef::String({var}.as_str())"),
        _ => return None,
    })
}

fn node_ref_expr(target: &MsgEntry, var_ref: &str) -> String {
    if target.is_extern {
        format!("&__Ext_{}({var_ref})", mangle(&target.full_name))
    } else {
        var_ref.to_owned()
    }
}

fn generate_from_fds(config: &Config, fds: &FileDescriptorSet) -> Result<String, BuildError> {
    let mut all_msgs: HashMap<String, MsgEntry> = HashMap::new();
    let mut map_entries: HashMap<String, MapEntrySpec> = HashMap::new();

    for file in &fds.file {
        collect_file_messages(config, file, &mut all_msgs, &mut map_entries);
    }

    // Seed target local messages.
    let mut selected: BTreeSet<String> = BTreeSet::new();
    let has_filter = !config.packages.is_empty() || !config.messages.is_empty();
    for (full_name, entry) in &all_msgs {
        if entry.is_extern {
            continue;
        }
        if !has_filter {
            selected.insert(full_name.clone());
            continue;
        }
        if config.packages.iter().any(|p| p == &entry.package) {
            selected.insert(full_name.clone());
            continue;
        }
        let bare = full_name.trim_start_matches('.');
        if config.messages.iter().any(|m| m == bare) {
            selected.insert(full_name.clone());
        }
    }

    // BFS transitive dependencies across both local and extern messages.
    let mut queue: VecDeque<String> = selected.iter().cloned().collect();
    let mut extern_needed: BTreeSet<String> = BTreeSet::new();

    while let Some(name) = queue.pop_front() {
        let entry = all_msgs
            .get(&name)
            .ok_or_else(|| BuildError::MissingMessage(name.clone()))?
            .clone();
        for f in &entry.descriptor.field {
            if f.r#type == Some(Type::TYPE_MESSAGE) {
                let Some(tn) = f.type_name.as_deref() else {
                    continue;
                };
                if let Some(map_spec) = map_entries.get(tn) {
                    if map_spec.value.r#type == Some(Type::TYPE_MESSAGE)
                        && let Some(val_tn) = map_spec.value.type_name.as_deref()
                    {
                        let target = all_msgs
                            .get(val_tn)
                            .ok_or_else(|| BuildError::MissingMessage(val_tn.to_owned()))?;
                        if target.is_extern {
                            if extern_needed.insert(val_tn.to_owned()) {
                                queue.push_back(val_tn.to_owned());
                            }
                        } else if selected.insert(val_tn.to_owned()) {
                            queue.push_back(val_tn.to_owned());
                        }
                    }
                } else {
                    let target = all_msgs
                        .get(tn)
                        .ok_or_else(|| BuildError::MissingMessage(tn.to_owned()))?;
                    if target.is_extern {
                        if extern_needed.insert(tn.to_owned()) {
                            queue.push_back(tn.to_owned());
                        }
                    } else if selected.insert(tn.to_owned()) {
                        queue.push_back(tn.to_owned());
                    }
                }
            }
        }
    }

    let mut out = String::new();
    out.push_str("// @generated by protoarc-build. DO NOT EDIT.\n\n");
    out.push_str("#[allow(unused_imports)]\nuse ::buffa::Enumeration as _;\n\n");
    out.push_str(
        "/// Convenience methods for compiled [`::protoarc_rule::NodeView`] protobuf messages.\n",
    );
    out.push_str(
        "pub trait ProtoArcCompiled: ::protoarc_rule::NodeView<::protoarc_rule::TreeHash> + ::core::marker::Sized {\n",
    );
    out.push_str(
        "    /// Compute the canonical SHA-256 `RedactionMode::None` `TreeHash` using provisional chunk settings.\n",
    );
    out.push_str("    #[inline]\n");
    out.push_str("    fn protoarc_tree_hash(&self) -> ::core::result::Result<::protoarc_rule::TreeHash, ::protoarc_rule::RuleError> {\n");
    out.push_str("        let cfg = ::protoarc_rule::ChunkTreeConfig::new(256, 4096, 4)?;\n");
    out.push_str(
        "        ::protoarc_rule::hash_node_dyn(&::protoarc_rule::Sha256Alg::new(), &cfg, ::protoarc_rule::RedactionMode::None, self)\n",
    );
    out.push_str("    }\n\n");
    out.push_str(
        "    /// Compute a structural `RedactionMode::None` `TreeHash` under `alg` with provisional chunk settings.\n",
    );
    out.push_str("    #[inline]\n");
    out.push_str("    fn protoarc_tree_hash_with(&self, alg: &dyn ::protoarc_rule::HasherAlg) -> ::core::result::Result<::protoarc_rule::TreeHash, ::protoarc_rule::RuleError> {\n");
    out.push_str("        let cfg = ::protoarc_rule::ChunkTreeConfig::new(256, 4096, 4)?;\n");
    out.push_str("        ::protoarc_rule::hash_node_dyn(alg, &cfg, ::protoarc_rule::RedactionMode::None, self)\n");
    out.push_str("    }\n\n");
    out.push_str("    /// Compute a v3 `TreeHash` under `alg`, `cfg`, and `mode`.\n");
    out.push_str("    #[inline]\n");
    out.push_str("    fn protoarc_tree_hash_in(&self, alg: &dyn ::protoarc_rule::HasherAlg, cfg: &::protoarc_rule::ChunkTreeConfig, mode: ::protoarc_rule::RedactionMode) -> ::core::result::Result<::protoarc_rule::TreeHash, ::protoarc_rule::RuleError> {\n");
    out.push_str("        ::protoarc_rule::hash_node_dyn(alg, cfg, mode, self)\n");
    out.push_str("    }\n");
    out.push_str("}\n\n");

    out.push_str(
        "fn __protoarc_encode_varint(mut v: u64, buf: &mut ::buffa::alloc::vec::Vec<u8>) {\n",
    );
    out.push_str("    while v >= 0x80 {\n");
    out.push_str("        buf.push((v as u8) | 0x80);\n");
    out.push_str("        v >>= 7;\n");
    out.push_str("    }\n");
    out.push_str("    buf.push(v as u8);\n");
    out.push_str("}\n\n");

    out.push_str("fn __protoarc_visit_unknowns<V: ::protoarc_rule::UnknownVisitor>(uf_set: &::buffa::UnknownFields, v: &mut V) -> ::core::result::Result<(), V::Error> {\n");
    out.push_str("    for uf in uf_set.iter() {\n");
    out.push_str("        match &uf.data {\n");
    out.push_str("            ::buffa::unknown_fields::UnknownFieldData::Varint(val) => {\n");
    out.push_str("                let mut tmp = ::buffa::alloc::vec::Vec::with_capacity(10);\n");
    out.push_str("                __protoarc_encode_varint(*val, &mut tmp);\n");
    out.push_str(
        "                v.visit_unknown(uf.number, ::protoarc_rule::WireType::Varint, &tmp)?;\n",
    );
    out.push_str("            }\n");
    out.push_str("            ::buffa::unknown_fields::UnknownFieldData::Fixed64(val) => {\n");
    out.push_str("                v.visit_unknown(uf.number, ::protoarc_rule::WireType::Fixed64, &val.to_le_bytes())?;\n");
    out.push_str("            }\n");
    out.push_str("            ::buffa::unknown_fields::UnknownFieldData::Fixed32(val) => {\n");
    out.push_str("                v.visit_unknown(uf.number, ::protoarc_rule::WireType::Fixed32, &val.to_le_bytes())?;\n");
    out.push_str("            }\n");
    out.push_str(
        "            ::buffa::unknown_fields::UnknownFieldData::LengthDelimited(b) => {\n",
    );
    out.push_str("                v.visit_unknown(uf.number, ::protoarc_rule::WireType::LengthDelimited, b.as_slice())?;\n");
    out.push_str("            }\n");
    out.push_str("            ::buffa::unknown_fields::UnknownFieldData::Group(_) => {\n");
    out.push_str("                return ::core::result::Result::Err(::core::convert::From::from(::protoarc_rule::RuleError::InvalidWireType(3)));\n");
    out.push_str("            }\n");
    out.push_str("        }\n");
    out.push_str("    }\n");
    out.push_str("    ::core::result::Result::Ok(())\n");
    out.push_str("}\n\n");

    // Emit wrapper structs for referenced extern messages.
    for ext_name in &extern_needed {
        let entry = &all_msgs[ext_name];
        emit_message_impl(entry, &all_msgs, &map_entries, &mut out)?;
    }

    // Emit direct impls for selected local messages.
    for loc_name in &selected {
        let entry = &all_msgs[loc_name];
        emit_message_impl(entry, &all_msgs, &map_entries, &mut out)?;
        writeln!(
            out,
            "impl ProtoArcCompiled for {} {{}}",
            entry.rust_type_path
        )
        .unwrap();
    }

    Ok(out)
}

enum SingularKind<'a> {
    String,
    Bytes,
    Message(&'a MsgEntry),
    Scalar(Type),
}

enum FieldShape<'a> {
    Oneof {
        number: u32,
        oneof_field: String,
        enum_name: String,
        variant: String,
        singular: SingularKind<'a>,
    },
    Map {
        number: u32,
        field_ident: String,
        key_ty: Type,
        val_ty: Type,
        val_type_name: Option<&'a str>,
        val_kind: SingularKind<'a>,
    },
    Repeated {
        number: u32,
        field_ident: String,
        elem_ty: Type,
        elem_type_name: Option<&'a str>,
        elem_kind: SingularKind<'a>,
    },
    OptionalMessage {
        number: u32,
        field_ident: String,
        target: &'a MsgEntry,
    },
    RequiredValue {
        number: u32,
        field_ident: String,
        singular: SingularKind<'a>,
    },
    ExplicitValue {
        number: u32,
        field_ident: String,
        singular: SingularKind<'a>,
    },
    ImplicitValue {
        number: u32,
        field_ident: String,
        ty: Type,
        singular: SingularKind<'a>,
    },
}

fn resolve_singular_kind<'a>(
    parent_name: &str,
    field_name: &str,
    ty: Type,
    type_name: Option<&str>,
    all_msgs: &'a HashMap<String, MsgEntry>,
) -> Result<SingularKind<'a>, BuildError> {
    match ty {
        Type::TYPE_STRING => Ok(SingularKind::String),
        Type::TYPE_BYTES => Ok(SingularKind::Bytes),
        Type::TYPE_MESSAGE => {
            let tn = type_name.ok_or_else(|| BuildError::UnsupportedField {
                message: parent_name.to_owned(),
                field: field_name.to_owned(),
                detail: "missing message type_name".into(),
            })?;
            let target = all_msgs
                .get(tn)
                .ok_or_else(|| BuildError::MissingMessage(tn.to_owned()))?;
            Ok(SingularKind::Message(target))
        }
        other => {
            if scalar_ctor(other, "__v").is_none() {
                return Err(BuildError::UnsupportedField {
                    message: parent_name.to_owned(),
                    field: field_name.to_owned(),
                    detail: format!("unsupported value type {other:?}"),
                });
            }
            Ok(SingularKind::Scalar(other))
        }
    }
}

fn emit_singular_visit(kind: &SingularKind<'_>, fnum: Option<u32>, val_expr: &str) -> String {
    let prefix = fnum.map(|n| format!("{n}u32, ")).unwrap_or_default();
    match kind {
        SingularKind::String => format!("visitor.visit_string({prefix}{val_expr}.as_str())"),
        SingularKind::Bytes => format!(
            "visitor.visit_bytes({prefix}::core::convert::AsRef::<[u8]>::as_ref({val_expr}))"
        ),
        SingularKind::Message(target) => {
            let arg = node_ref_expr(target, val_expr);
            format!("visitor.visit_message_node({prefix}{arg})")
        }
        SingularKind::Scalar(ty) => {
            let sc = scalar_ctor(*ty, val_expr).expect("validated scalar type");
            format!("visitor.visit_scalar({prefix}{sc})")
        }
    }
}

fn classify_field<'a>(
    entry: &MsgEntry,
    f: &'a FieldDescriptorProto,
    all_msgs: &'a HashMap<String, MsgEntry>,
    map_entries: &'a HashMap<String, MapEntrySpec>,
) -> Result<FieldShape<'a>, BuildError> {
    let number = f.number.unwrap_or(0) as u32;
    let f_name = f.name.as_deref().unwrap_or("");
    let ty = f.r#type.ok_or_else(|| BuildError::UnsupportedField {
        message: entry.full_name.clone(),
        field: f_name.to_owned(),
        detail: "unknown protobuf type".into(),
    })?;

    if let Some(oneof_idx) = f.oneof_index
        && !f.proto3_optional.unwrap_or(false)
    {
        let oneof_decl = entry
            .descriptor
            .oneof_decl
            .get(oneof_idx as usize)
            .ok_or_else(|| BuildError::UnsupportedField {
                message: entry.full_name.clone(),
                field: f_name.to_owned(),
                detail: format!("invalid oneof_index {oneof_idx}"),
            })?;
        let singular = resolve_singular_kind(
            &entry.full_name,
            f_name,
            ty,
            f.type_name.as_deref(),
            all_msgs,
        )?;
        return Ok(FieldShape::Oneof {
            number,
            oneof_field: make_field_ident(&to_snake_case(oneof_decl.name.as_deref().unwrap_or(""))),
            enum_name: to_pascal_case(oneof_decl.name.as_deref().unwrap_or("")),
            variant: to_pascal_case(f_name),
            singular,
        });
    }

    let field_ident = make_field_ident(f_name);
    if f.label == Some(Label::LABEL_REPEATED) {
        if ty == Type::TYPE_MESSAGE
            && let Some(tn) = f.type_name.as_deref()
            && let Some(ms) = map_entries.get(tn)
        {
            let key_ty = ms.key.r#type.ok_or_else(|| BuildError::UnsupportedField {
                message: entry.full_name.clone(),
                field: f_name.to_owned(),
                detail: "missing map key type".into(),
            })?;
            let val_ty = ms
                .value
                .r#type
                .ok_or_else(|| BuildError::UnsupportedField {
                    message: entry.full_name.clone(),
                    field: f_name.to_owned(),
                    detail: "missing map value type".into(),
                })?;
            let val_kind = resolve_singular_kind(
                &entry.full_name,
                f_name,
                val_ty,
                ms.value.type_name.as_deref(),
                all_msgs,
            )?;
            return Ok(FieldShape::Map {
                number,
                field_ident,
                key_ty,
                val_ty,
                val_type_name: ms.value.type_name.as_deref(),
                val_kind,
            });
        }
        let elem_kind = resolve_singular_kind(
            &entry.full_name,
            f_name,
            ty,
            f.type_name.as_deref(),
            all_msgs,
        )?;
        return Ok(FieldShape::Repeated {
            number,
            field_ident,
            elem_ty: ty,
            elem_type_name: f.type_name.as_deref(),
            elem_kind,
        });
    }

    let singular = resolve_singular_kind(
        &entry.full_name,
        f_name,
        ty,
        f.type_name.as_deref(),
        all_msgs,
    )?;
    if let SingularKind::Message(target) = singular {
        return Ok(FieldShape::OptionalMessage {
            number,
            field_ident,
            target,
        });
    }
    if field_is_required_scalar(entry, f) {
        return Ok(FieldShape::RequiredValue {
            number,
            field_ident,
            singular,
        });
    }
    if field_has_explicit_presence(entry, f) {
        return Ok(FieldShape::ExplicitValue {
            number,
            field_ident,
            singular,
        });
    }
    Ok(FieldShape::ImplicitValue {
        number,
        field_ident,
        ty,
        singular,
    })
}

impl FieldShape<'_> {
    fn presence_cond(&self, mod_path: &str, self_ref: &str) -> String {
        match self {
            Self::Oneof {
                oneof_field,
                enum_name,
                variant,
                ..
            } => format!(
                "::core::matches!(&{self_ref}.{oneof_field}, ::core::option::Option::Some({mod_path}::{enum_name}::{variant}(_)))"
            ),
            Self::Map { field_ident, .. } | Self::Repeated { field_ident, .. } => {
                format!("!{self_ref}.{field_ident}.is_empty()")
            }
            Self::OptionalMessage { field_ident, .. } => {
                format!("{self_ref}.{field_ident}.is_set()")
            }
            Self::RequiredValue { .. } => "true".to_owned(),
            Self::ExplicitValue { field_ident, .. } => {
                format!("{self_ref}.{field_ident}.is_some()")
            }
            Self::ImplicitValue {
                field_ident, ty, ..
            } => non_default_cond(*ty, &format!("{self_ref}.{field_ident}")),
        }
    }

    fn emit_visit_arm(&self, prefix: &str, mod_path: &str, self_ref: &str, out: &mut String) {
        match self {
            Self::Oneof {
                number,
                oneof_field,
                enum_name,
                variant,
                singular,
            } => {
                let val_expr = match singular {
                    SingularKind::Message(_) => "__val.as_ref()",
                    _ => "__val",
                };
                let call = emit_singular_visit(singular, Some(*number), val_expr);
                writeln!(
                    out,
                    "        if let ::core::option::Option::Some({mod_path}::{enum_name}::{variant}(__val)) = &{self_ref}.{oneof_field} {{"
                )
                .unwrap();
                writeln!(out, "            {call}?;").unwrap();
                writeln!(out, "        }}").unwrap();
            }
            Self::Map {
                number,
                field_ident,
                ..
            } => {
                writeln!(out, "        if !{self_ref}.{field_ident}.is_empty() {{").unwrap();
                writeln!(
                    out,
                    "            visitor.visit_map({number}u32, &__Map_{prefix}_{number} {{ len: {self_ref}.{field_ident}.len(), iter: {self_ref}.{field_ident}.iter(), _marker: ::core::marker::PhantomData }})?;",
                )
                .unwrap();
                writeln!(out, "        }}").unwrap();
            }
            Self::Repeated {
                number,
                field_ident,
                ..
            } => {
                writeln!(out, "        if !{self_ref}.{field_ident}.is_empty() {{").unwrap();
                writeln!(
                    out,
                    "            visitor.visit_repeated({number}u32, &__Rep_{prefix}_{number}({self_ref}.{field_ident}.as_slice()))?;",
                )
                .unwrap();
                writeln!(out, "        }}").unwrap();
            }
            Self::OptionalMessage {
                number,
                field_ident,
                target,
            } => {
                let arg = node_ref_expr(target, "__sub");
                writeln!(
                    out,
                    "        if let ::core::option::Option::Some(__sub) = {self_ref}.{field_ident}.as_option() {{"
                )
                .unwrap();
                writeln!(
                    out,
                    "            visitor.visit_message_node({number}u32, {arg})?;",
                )
                .unwrap();
                writeln!(out, "        }}").unwrap();
            }
            Self::RequiredValue {
                number,
                field_ident,
                singular,
            } => {
                let access = format!("{self_ref}.{field_ident}");
                let val_expr = match singular {
                    SingularKind::String => access,
                    _ => format!("&{access}"),
                };
                let call = emit_singular_visit(singular, Some(*number), &val_expr);
                writeln!(out, "        {call}?;").unwrap();
            }
            Self::ExplicitValue {
                number,
                field_ident,
                singular,
            } => {
                let call = emit_singular_visit(singular, Some(*number), "__val");
                writeln!(
                    out,
                    "        if let ::core::option::Option::Some(__val) = &{self_ref}.{field_ident} {{"
                )
                .unwrap();
                writeln!(out, "            {call}?;").unwrap();
                writeln!(out, "        }}").unwrap();
            }
            Self::ImplicitValue {
                number,
                field_ident,
                ty,
                singular,
            } => {
                let access = format!("{self_ref}.{field_ident}");
                let cond = non_default_cond(*ty, &access);
                let val_expr = match singular {
                    SingularKind::String => access,
                    _ => format!("&{access}"),
                };
                let call = emit_singular_visit(singular, Some(*number), &val_expr);
                writeln!(out, "        if {cond} {{").unwrap();
                writeln!(out, "            {call}?;").unwrap();
                writeln!(out, "        }}").unwrap();
            }
        }
    }
}

fn emit_message_impl(
    entry: &MsgEntry,
    all_msgs: &HashMap<String, MsgEntry>,
    map_entries: &HashMap<String, MapEntrySpec>,
    out: &mut String,
) -> Result<(), BuildError> {
    let prefix = mangle(&entry.full_name);
    let self_ref = if entry.is_extern {
        "self.0".to_owned()
    } else {
        "self".to_owned()
    };

    if entry.is_extern {
        writeln!(
            out,
            "struct __Ext_{prefix}<'a>(&'a {});",
            entry.rust_type_path
        )
        .unwrap();
    }

    let mut fields: Vec<&FieldDescriptorProto> = entry.descriptor.field.iter().collect();
    fields.sort_by_key(|f| f.number.unwrap_or(0));
    let shapes: Vec<FieldShape<'_>> = fields
        .iter()
        .map(|f| classify_field(entry, f, all_msgs, map_entries))
        .collect::<Result<Vec<_>, _>>()?;

    // Pre-emit helper view structs for repeated and map fields.
    let mut helpers = String::new();
    for shape in &shapes {
        match shape {
            FieldShape::Map {
                number: fnum,
                field_ident,
                key_ty,
                val_ty,
                val_type_name,
                val_kind,
            } => {
                let key_rust =
                    rust_type_for_map_key(*key_ty).ok_or_else(|| BuildError::UnsupportedField {
                        message: entry.full_name.clone(),
                        field: field_ident.clone(),
                        detail: format!("unsupported map key {key_ty:?}"),
                    })?;
                let (val_param, val_rust, val_bound) = repeated_elem_type(
                    &entry.full_name,
                    field_ident,
                    *val_ty,
                    *val_type_name,
                    all_msgs,
                )?;
                let k_expr = map_key_ref_expr(*key_ty, "k").unwrap();
                let val_visit = emit_singular_visit(val_kind, None, "val");
                let view_name = format!("__Map_{prefix}_{fnum}");
                let struct_generics = match val_param {
                    Some("__E") => "<'a, I, __E: ::buffa::Enumeration>",
                    Some(_) => "<'a, I, __B>",
                    None => "<'a, I>",
                };
                let impl_generics = match val_param {
                    Some(gp) => format!("<'a, I, {gp}>"),
                    None => "<'a, I>".to_owned(),
                };
                let extra_where = val_bound.unwrap_or_default();
                writeln!(
                    helpers,
                    "struct {view_name}{struct_generics} {{ len: usize, iter: I, _marker: ::core::marker::PhantomData<&'a ()> }}"
                )
                .unwrap();
                writeln!(
                    helpers,
                    "impl{impl_generics} ::protoarc_rule::MapView<::protoarc_rule::TreeHash> for {view_name}{impl_generics}"
                )
                .unwrap();
                writeln!(
                    helpers,
                    "where I: ::core::clone::Clone + ::core::iter::Iterator<Item = (&'a {key_rust}, &'a {val_rust})>,{extra_where}"
                )
                .unwrap();
                writeln!(helpers, "{{").unwrap();
                writeln!(helpers, "    fn len(&self) -> usize {{ self.len }}").unwrap();
                writeln!(
                    helpers,
                    "    fn visit_entries<__V: ::protoarc_rule::MapEntryVisitor<::protoarc_rule::TreeHash>>(&self, visitor: &mut __V) -> ::core::result::Result<(), __V::Error> {{"
                )
                .unwrap();
                writeln!(
                    helpers,
                    "        let mut sorted: ::buffa::alloc::vec::Vec<(::protoarc_rule::MapKeyRef<'_>, &{val_rust})> = self.iter.clone().map(|(k, v)| ({k_expr}, v)).collect();"
                )
                .unwrap();
                writeln!(helpers, "        sorted.sort_by_key(|(k, _)| *k);").unwrap();
                writeln!(helpers, "        for (k, val) in sorted {{").unwrap();
                writeln!(helpers, "            visitor.begin_entry(k)?;").unwrap();
                writeln!(helpers, "            {val_visit}?;").unwrap();
                writeln!(helpers, "        }}").unwrap();
                writeln!(helpers, "        ::core::result::Result::Ok(())").unwrap();
                writeln!(helpers, "    }}").unwrap();
                writeln!(helpers, "}}\n").unwrap();
            }
            FieldShape::Repeated {
                number: fnum,
                field_ident,
                elem_ty,
                elem_type_name,
                elem_kind,
            } => {
                let (elem_param, elem_rust, elem_bound) = repeated_elem_type(
                    &entry.full_name,
                    field_ident,
                    *elem_ty,
                    *elem_type_name,
                    all_msgs,
                )?;
                let item_visit = emit_singular_visit(elem_kind, None, "item");
                let view_name = format!("__Rep_{prefix}_{fnum}");
                let struct_generics = match elem_param {
                    Some("__E") => "<'a, __E: ::buffa::Enumeration>",
                    Some(_) => "<'a, __B>",
                    None => "<'a>",
                };
                let impl_generics = match elem_param {
                    Some(gp) => format!("<'a, {gp}>"),
                    None => "<'a>".to_owned(),
                };
                let extra_where = elem_bound
                    .map(|b| format!(" where {b}"))
                    .unwrap_or_default();
                writeln!(
                    helpers,
                    "struct {view_name}{struct_generics}(&'a [{elem_rust}]);"
                )
                .unwrap();
                writeln!(
                    helpers,
                    "impl{impl_generics} ::protoarc_rule::RepeatedView<::protoarc_rule::TreeHash> for {view_name}{impl_generics}{extra_where} {{"
                )
                .unwrap();
                writeln!(helpers, "    fn len(&self) -> usize {{ self.0.len() }}").unwrap();
                writeln!(
                    helpers,
                    "    fn visit_items<__V: ::protoarc_rule::ValueVisitor<::protoarc_rule::TreeHash>>(&self, visitor: &mut __V) -> ::core::result::Result<(), __V::Error> {{"
                )
                .unwrap();
                writeln!(helpers, "        for item in self.0 {{").unwrap();
                writeln!(helpers, "            {item_visit}?;").unwrap();
                writeln!(helpers, "        }}").unwrap();
                writeln!(helpers, "        ::core::result::Result::Ok(())").unwrap();
                writeln!(helpers, "    }}").unwrap();
                writeln!(helpers, "}}\n").unwrap();
            }
            _ => {}
        }
    }
    out.push_str(&helpers);

    // Emit NodeView impl for either `__Ext_<prefix><'a>` or `<RustPath>`.
    if entry.is_extern {
        writeln!(
            out,
            "impl ::protoarc_rule::NodeView<::protoarc_rule::TreeHash> for __Ext_{prefix}<'_> {{"
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "impl ::protoarc_rule::NodeView<::protoarc_rule::TreeHash> for {} {{",
            entry.rust_type_path
        )
        .unwrap();
    }
    writeln!(
        out,
        "    fn kind(&self) -> ::protoarc_rule::NodeKind {{ ::protoarc_rule::NodeKind::Message }}"
    )
    .unwrap();

    // field_count
    writeln!(out, "    fn field_count(&self) -> usize {{").unwrap();
    writeln!(out, "        let mut count = 0usize;").unwrap();
    for shape in &shapes {
        let cond = shape.presence_cond(&entry.mod_path, &self_ref);
        writeln!(out, "        if {cond} {{ count += 1; }}").unwrap();
    }
    writeln!(out, "        count").unwrap();
    writeln!(out, "    }}").unwrap();

    // visit_fields in strictly ascending field_number order
    writeln!(
        out,
        "    fn visit_fields<__V: ::protoarc_rule::FieldVisitor<::protoarc_rule::TreeHash>>(&self, visitor: &mut __V) -> ::core::result::Result<(), __V::Error> {{"
    )
    .unwrap();
    for shape in &shapes {
        shape.emit_visit_arm(&prefix, &entry.mod_path, &self_ref, out);
    }
    writeln!(out, "        ::core::result::Result::Ok(())").unwrap();
    writeln!(out, "    }}").unwrap();

    // unknown_count & visit_unknown
    writeln!(
        out,
        "    fn unknown_count(&self) -> usize {{ {self_ref}.__buffa_unknown_fields.len() }}"
    )
    .unwrap();
    writeln!(
        out,
        "    fn visit_unknown<__V: ::protoarc_rule::UnknownVisitor>(&self, visitor: &mut __V) -> ::core::result::Result<(), __V::Error> {{"
    )
    .unwrap();
    writeln!(
        out,
        "        __protoarc_visit_unknowns(&{self_ref}.__buffa_unknown_fields, visitor)"
    )
    .unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "}}\n").unwrap();

    Ok(())
}

fn rust_type_for_map_key(ty: Type) -> Option<&'static str> {
    Some(match ty {
        Type::TYPE_BOOL => "bool",
        Type::TYPE_INT32 | Type::TYPE_SINT32 | Type::TYPE_SFIXED32 => "i32",
        Type::TYPE_INT64 | Type::TYPE_SINT64 | Type::TYPE_SFIXED64 => "i64",
        Type::TYPE_UINT32 | Type::TYPE_FIXED32 => "u32",
        Type::TYPE_UINT64 | Type::TYPE_FIXED64 => "u64",
        Type::TYPE_STRING => "::buffa::alloc::string::String",
        _ => return None,
    })
}

fn repeated_elem_type(
    parent_name: &str,
    field_name: &str,
    ty: Type,
    type_name: Option<&str>,
    all_msgs: &HashMap<String, MsgEntry>,
) -> Result<(Option<&'static str>, String, Option<String>), BuildError> {
    Ok(match ty {
        Type::TYPE_BOOL => (None, "bool".to_owned(), None),
        Type::TYPE_INT32 | Type::TYPE_SINT32 | Type::TYPE_SFIXED32 => {
            (None, "i32".to_owned(), None)
        }
        Type::TYPE_INT64 | Type::TYPE_SINT64 | Type::TYPE_SFIXED64 => {
            (None, "i64".to_owned(), None)
        }
        Type::TYPE_UINT32 | Type::TYPE_FIXED32 => (None, "u32".to_owned(), None),
        Type::TYPE_UINT64 | Type::TYPE_FIXED64 => (None, "u64".to_owned(), None),
        Type::TYPE_FLOAT => (None, "f32".to_owned(), None),
        Type::TYPE_DOUBLE => (None, "f64".to_owned(), None),
        Type::TYPE_STRING => (None, "::buffa::alloc::string::String".to_owned(), None),
        Type::TYPE_BYTES => (
            Some("__B"),
            "__B".to_owned(),
            Some("__B: ::core::convert::AsRef<[u8]>".to_owned()),
        ),
        Type::TYPE_ENUM => (
            Some("__E"),
            "::buffa::EnumValue<__E>".to_owned(),
            Some("__E: ::buffa::Enumeration".to_owned()),
        ),
        Type::TYPE_MESSAGE => {
            let tn = type_name.ok_or_else(|| BuildError::UnsupportedField {
                message: parent_name.to_owned(),
                field: field_name.to_owned(),
                detail: "missing message type_name".into(),
            })?;
            let target = all_msgs
                .get(tn)
                .ok_or_else(|| BuildError::MissingMessage(tn.to_owned()))?;
            (None, target.rust_type_path.clone(), None)
        }
        other => {
            return Err(BuildError::UnsupportedField {
                message: parent_name.to_owned(),
                field: field_name.to_owned(),
                detail: format!("unsupported field type {other:?}"),
            });
        }
    })
}
