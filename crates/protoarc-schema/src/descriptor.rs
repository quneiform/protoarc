//! Descriptors from [`TypeInfo`]: one `FileDescriptorProto` per derived type, the
//! `FileDescriptorSet` a set of types needs, and the schema identity.
//!
//! Each top-level derived type gets a file of its own, `pkg/v1/snake_name.proto`, in
//! `edition = "2023"` with `option features.field_presence = IMPLICIT;`, holding that one message or enum (and a data enum's variant messages nested in its
//! wrapper). A file depends on the files of the types its fields refer to, listed by name in
//! ascending order. Doc comments become `source_code_info` locations carrying
//! `leading_comments` and no span: the derive has no source text to point into.
//!
//! Presence is mapped as hand-written protos in this tree declare it: a plain scalar or enum
//! has the file's IMPLICIT presence; an `Option<T>` scalar or enum says
//! `[features.field_presence = EXPLICIT]`; a message field has explicit presence already and
//! says nothing; a repeated field has no presence. Repeated scalars are packed, edition
//! 2023's default.

use std::collections::{BTreeMap, BTreeSet};

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::feature_set::FieldPresence;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::source_code_info::Location;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, EnumDescriptorProto, EnumValueDescriptorProto, FeatureSet,
    FieldDescriptorProto, FieldOptions, FileDescriptorProto, FileDescriptorSet, FileOptions,
    OneofDescriptorProto, SourceCodeInfo,
};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::info::{Cardinality, ScalarKind, Shape, TypeInfo, ValueKind};

/// Field numbers inside descriptor.proto, for `source_code_info` paths.
mod path_number {
    pub const FILE_MESSAGE_TYPE: i32 = 4;
    pub const FILE_ENUM_TYPE: i32 = 5;
    pub const MESSAGE_FIELD: i32 = 2;
    pub const MESSAGE_NESTED_TYPE: i32 = 3;
    pub const ENUM_VALUE: i32 = 2;
}

/// Why a set of descriptors could not be assembled.
#[non_exhaustive]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SchemaError {
    #[error("file {file} is claimed by two different descriptors (types {first} and {second})")]
    FileCollision {
        file: String,
        first: String,
        second: String,
    },
    #[error("no file in the set declares a top-level message or enum named {0}")]
    TypeNotInSet(String),
    #[error("file {file} imports {dependency}, which the set does not hold")]
    MissingDependency { file: String, dependency: String },
    #[error("file {file} names import {index} as public or weak, and has no such import")]
    ImportIndex { file: String, index: i32 },
    #[error("the descriptor set does not build a pool: {0}")]
    Pool(String),
}

// ── One type's file ────────────────────────────────────────────────────────────────────────

/// The `FileDescriptorProto` holding `info`, with doc comments as `source_code_info`.
pub fn file_of(info: &'static TypeInfo) -> FileDescriptorProto {
    let mut locations = Vec::new();
    let mut file = FileDescriptorProto {
        name: Some(info.file.to_owned()),
        package: Some(info.package.to_owned()),
        dependency: dependencies_of(info).into_iter().collect(),
        syntax: Some("editions".to_owned()),
        edition: Some(Edition::EDITION_2023),
        options: FileOptions {
            features: presence(FieldPresence::IMPLICIT),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    match info.shape {
        Shape::Message { .. } => {
            let path = vec![path_number::FILE_MESSAGE_TYPE, 0];
            file.message_type
                .push(message_of(info, &path, &mut locations));
        }
        Shape::Enum { .. } => {
            let path = vec![path_number::FILE_ENUM_TYPE, 0];
            file.enum_type.push(enum_of(info, &path, &mut locations));
        }
    }
    if !locations.is_empty() {
        file.source_code_info = SourceCodeInfo {
            location: locations,
            ..Default::default()
        }
        .into();
    }
    file
}

/// The files of the types `info`'s fields refer to, other than `info`'s own.
fn dependencies_of(info: &'static TypeInfo) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    let mut stack = vec![info];
    while let Some(ty) = stack.pop() {
        let Shape::Message { fields, nested, .. } = ty.shape else {
            continue;
        };
        for field in fields {
            if let Some(target) = referenced(field.kind)
                && target.file != info.file
            {
                files.insert(target.file.to_owned());
            }
        }
        stack.extend(nested.iter().map(|n| n()));
    }
    files
}

fn referenced(kind: ValueKind) -> Option<&'static TypeInfo> {
    match kind {
        ValueKind::Scalar(_) => None,
        ValueKind::Message(f) | ValueKind::Enum(f) => Some(f()),
    }
}

fn presence(
    field_presence: FieldPresence,
) -> buffa::MessageField<FeatureSet, buffa::Inline<FeatureSet>> {
    FeatureSet {
        field_presence: Some(field_presence),
        ..Default::default()
    }
    .into()
}

fn comment_location(docs: &[&str], path: &[i32], locations: &mut Vec<Location>) {
    if docs.is_empty() {
        return;
    }
    let mut text = String::new();
    for line in docs {
        text.push_str(line);
        text.push('\n');
    }
    locations.push(Location {
        path: path.to_vec(),
        leading_comments: Some(text),
        ..Default::default()
    });
}

fn message_of(
    info: &'static TypeInfo,
    path: &[i32],
    locations: &mut Vec<Location>,
) -> DescriptorProto {
    let Shape::Message {
        fields,
        oneof,
        nested,
    } = info.shape
    else {
        unreachable!("message_of called with an enum");
    };
    comment_location(info.docs, path, locations);
    let mut message = DescriptorProto {
        name: Some(info.short_name().to_owned()),
        ..Default::default()
    };
    if let Some(name) = oneof {
        message.oneof_decl.push(OneofDescriptorProto {
            name: Some(name.to_owned()),
            ..Default::default()
        });
    }
    for (index, field) in fields.iter().enumerate() {
        let mut descriptor = FieldDescriptorProto {
            name: Some(field.name.to_owned()),
            number: Some(field.number as i32),
            label: Some(if field.cardinality == Cardinality::Repeated {
                Label::LABEL_REPEATED
            } else {
                Label::LABEL_OPTIONAL
            }),
            json_name: Some(json_name(field.name)),
            ..Default::default()
        };
        let is_message = matches!(field.kind, ValueKind::Message(_));
        match field.kind {
            ValueKind::Scalar(scalar) => descriptor.r#type = Some(scalar_type(scalar)),
            ValueKind::Message(target) => {
                descriptor.r#type = Some(Type::TYPE_MESSAGE);
                descriptor.type_name = Some(format!(".{}", target().full_name));
            }
            ValueKind::Enum(target) => {
                descriptor.r#type = Some(Type::TYPE_ENUM);
                descriptor.type_name = Some(format!(".{}", target().full_name));
            }
        }
        match field.cardinality {
            Cardinality::OneofMember => descriptor.oneof_index = Some(0),
            Cardinality::Optional if !is_message => {
                descriptor.options = FieldOptions {
                    features: presence(FieldPresence::EXPLICIT),
                    ..Default::default()
                }
                .into();
            }
            Cardinality::Optional | Cardinality::Singular | Cardinality::Repeated => {}
        }
        let mut field_path = path.to_vec();
        field_path.extend([path_number::MESSAGE_FIELD, index as i32]);
        comment_location(field.docs, &field_path, locations);
        message.field.push(descriptor);
    }
    for (index, nested) in nested.iter().enumerate() {
        let mut nested_path = path.to_vec();
        nested_path.extend([path_number::MESSAGE_NESTED_TYPE, index as i32]);
        message
            .nested_type
            .push(message_of(nested(), &nested_path, locations));
    }
    message
}

fn enum_of(
    info: &'static TypeInfo,
    path: &[i32],
    locations: &mut Vec<Location>,
) -> EnumDescriptorProto {
    let Shape::Enum { values } = info.shape else {
        unreachable!("enum_of called with a message");
    };
    comment_location(info.docs, path, locations);
    let mut descriptor = EnumDescriptorProto {
        name: Some(info.short_name().to_owned()),
        ..Default::default()
    };
    for (index, value) in values.iter().enumerate() {
        let mut value_path = path.to_vec();
        value_path.extend([path_number::ENUM_VALUE, index as i32]);
        comment_location(value.docs, &value_path, locations);
        descriptor.value.push(EnumValueDescriptorProto {
            name: Some(value.name.to_owned()),
            number: Some(value.number),
            ..Default::default()
        });
    }
    descriptor
}

fn scalar_type(scalar: ScalarKind) -> Type {
    match scalar {
        ScalarKind::Uint32 => Type::TYPE_UINT32,
        ScalarKind::Uint64 => Type::TYPE_UINT64,
        ScalarKind::Int32 => Type::TYPE_INT32,
        ScalarKind::Int64 => Type::TYPE_INT64,
        ScalarKind::Bool => Type::TYPE_BOOL,
        ScalarKind::String => Type::TYPE_STRING,
        ScalarKind::Bytes => Type::TYPE_BYTES,
    }
}

/// protoc's JSON name: each `_` dropped and the letter after it upper-cased.
pub fn json_name(field_name: &str) -> String {
    let mut out = String::with_capacity(field_name.len());
    let mut upper_next = false;
    for c in field_name.chars() {
        if c == '_' {
            upper_next = true;
        } else if upper_next {
            out.extend(c.to_uppercase());
            upper_next = false;
        } else {
            out.push(c);
        }
    }
    out
}

// ── Sets ───────────────────────────────────────────────────────────────────────────────────

/// The `FileDescriptorSet` holding `types` and every type they refer to, each file once,
/// a file's dependencies before it. Two different descriptors claiming one file name (two
/// Rust types given the same schema name) are refused.
pub fn file_set(types: &[&'static TypeInfo]) -> Result<FileDescriptorSet, SchemaError> {
    let mut by_file: BTreeMap<&'static str, (&'static TypeInfo, FileDescriptorProto)> =
        BTreeMap::new();
    let mut walked = BTreeSet::new();
    let mut ordered = Vec::new();
    for ty in types {
        add_with_dependencies(ty, &mut by_file, &mut walked, &mut ordered)?;
    }
    Ok(FileDescriptorSet {
        file: ordered
            .into_iter()
            .map(|name| by_file[name].1.clone())
            .collect(),
        ..Default::default()
    })
}

/// Adds `info`'s file and, first, the files of every type it refers to. A file already held
/// with an equal descriptor is not added again, but the types this `info` refers to are still
/// walked: two Rust types can give one equal file (`x.Node { leaf: x.Leaf }`) while naming
/// different types under one name (two `x.Leaf`s), and only their dependencies differ.
/// `walked` holds each `TypeInfo` walked, by address, so a recursive type ends the walk.
fn add_with_dependencies(
    info: &'static TypeInfo,
    by_file: &mut BTreeMap<&'static str, (&'static TypeInfo, FileDescriptorProto)>,
    walked: &mut BTreeSet<usize>,
    ordered: &mut Vec<&'static str>,
) -> Result<(), SchemaError> {
    if !walked.insert(std::ptr::from_ref(info) as usize) {
        return Ok(());
    }
    let file = file_of(info);
    let held = match by_file.get(info.file) {
        Some((seen, seen_file)) if *seen_file != file => {
            return Err(SchemaError::FileCollision {
                file: info.file.to_owned(),
                first: seen.full_name.to_owned(),
                second: info.full_name.to_owned(),
            });
        }
        Some(_) => true,
        None => {
            by_file.insert(info.file, (info, file));
            false
        }
    };
    for target in referenced_top_level(info) {
        add_with_dependencies(target, by_file, walked, ordered)?;
    }
    if !held {
        ordered.push(info.file);
    }
    Ok(())
}

/// The top-level types `info`'s fields (and its variant messages' fields) refer to, a type in
/// `info`'s own file included: two Rust types can share one schema name, and only walking that
/// reference finds them. The messages nested in `info` are left out, by address: they are part
/// of `info`'s file, not types of their own.
fn referenced_top_level(info: &'static TypeInfo) -> Vec<&'static TypeInfo> {
    let mut nested_in = BTreeSet::new();
    let mut found = Vec::new();
    let mut stack = vec![info];
    while let Some(ty) = stack.pop() {
        let Shape::Message { fields, nested, .. } = ty.shape else {
            continue;
        };
        found.extend(fields.iter().filter_map(|f| referenced(f.kind)));
        for inner in nested.iter().map(|n| n()) {
            nested_in.insert(std::ptr::from_ref(inner) as usize);
            stack.push(inner);
        }
    }
    found.retain(|ty| !nested_in.contains(&(std::ptr::from_ref(*ty) as usize)));
    found
}

/// A `FileDescriptorSet` as bytes, as a Qrate ships it (`.fds`).
pub fn encode_file_set(set: &FileDescriptorSet) -> Vec<u8> {
    set.encode_to_vec()
}

// ── Identity ───────────────────────────────────────────────────────────────────────────────

/// A schema's identity: its full name and the SHA-256 of its canonical descriptor set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemaIdentity {
    pub full_name: &'static str,
    pub descriptor_sha256: [u8; 32],
}

impl std::fmt::Display for SchemaIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@sha256:", self.full_name)?;
        for byte in self.descriptor_sha256 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The canonical descriptor set of the top-level type `full_name` in `set`: the file that
/// declares it and every file it imports, transitively; each with `source_code_info` removed
/// and its dependency list sorted; the files sorted by name.
///
/// Only documentation, import order and file order are dropped, so a schema written as a
/// `.proto` and compiled by protoc and the same schema derived from a Rust type have one
/// canonical set when their descriptors otherwise agree.
pub fn canonical_set(
    set: &FileDescriptorSet,
    full_name: &str,
) -> Result<FileDescriptorSet, SchemaError> {
    let files: BTreeMap<&str, &FileDescriptorProto> = set
        .file
        .iter()
        .map(|f| (f.name.as_deref().unwrap_or_default(), f))
        .collect();
    let root = set
        .file
        .iter()
        .find(|f| declares(f, full_name))
        .ok_or_else(|| SchemaError::TypeNotInSet(full_name.to_owned()))?;
    let mut closure: BTreeMap<String, FileDescriptorProto> = BTreeMap::new();
    let mut stack = vec![root];
    while let Some(file) = stack.pop() {
        let name = file.name.clone().unwrap_or_default();
        if closure.contains_key(&name) {
            continue;
        }
        for dependency in &file.dependency {
            let Some(found) = files.get(dependency.as_str()) else {
                return Err(SchemaError::MissingDependency {
                    file: name,
                    dependency: dependency.clone(),
                });
            };
            stack.push(found);
        }
        closure.insert(name, canonical_file(file)?);
    }
    Ok(FileDescriptorSet {
        file: closure.into_values().collect(),
        ..Default::default()
    })
}

/// `file` with its source info dropped and its imports sorted by name. `public_dependency` and
/// `weak_dependency` index into the imports, so each is mapped through the sort and then sorted:
/// which import is public or weak stays part of the identity, and their order does not.
fn canonical_file(file: &FileDescriptorProto) -> Result<FileDescriptorProto, SchemaError> {
    let mut canonical = file.clone();
    canonical.source_code_info = Default::default();
    let mut order: Vec<usize> = (0..file.dependency.len()).collect();
    order.sort_by(|&a, &b| file.dependency[a].cmp(&file.dependency[b]));
    let mut moved_to = vec![0i32; order.len()];
    for (new, &old) in order.iter().enumerate() {
        moved_to[old] = i32::try_from(new).expect("fewer than 2^31 imports");
    }
    canonical.dependency = order
        .iter()
        .map(|&old| file.dependency[old].clone())
        .collect();
    let remap = |indices: &[i32]| -> Result<Vec<i32>, SchemaError> {
        let mut out = indices
            .iter()
            .map(|&index| {
                usize::try_from(index)
                    .ok()
                    .and_then(|i| moved_to.get(i).copied())
                    .ok_or_else(|| SchemaError::ImportIndex {
                        file: file.name.clone().unwrap_or_default(),
                        index,
                    })
            })
            .collect::<Result<Vec<i32>, _>>()?;
        out.sort_unstable();
        Ok(out)
    };
    canonical.public_dependency = remap(&file.public_dependency)?;
    canonical.weak_dependency = remap(&file.weak_dependency)?;
    Ok(canonical)
}

fn declares(file: &FileDescriptorProto, full_name: &str) -> bool {
    let package = file.package.as_deref().unwrap_or_default();
    let Some(short) = full_name.strip_prefix(package).and_then(|rest| {
        if package.is_empty() {
            Some(rest)
        } else {
            rest.strip_prefix('.')
        }
    }) else {
        return false;
    };
    file.message_type
        .iter()
        .any(|m| m.name.as_deref() == Some(short))
        || file
            .enum_type
            .iter()
            .any(|e| e.name.as_deref() == Some(short))
}

/// The identity of the top-level type `full_name` in `set`, whoever wrote the set: the
/// SHA-256 of its [`canonical_set`] encoded.
pub fn identity_of(
    set: &FileDescriptorSet,
    full_name: &'static str,
) -> Result<SchemaIdentity, SchemaError> {
    let canonical = canonical_set(set, full_name)?;
    Ok(SchemaIdentity {
        full_name,
        descriptor_sha256: Sha256::digest(canonical.encode_to_vec()).into(),
    })
}
