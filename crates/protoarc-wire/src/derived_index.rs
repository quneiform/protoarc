// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Descriptor extraction for schema-declared `[(protoarc.derived_index) = ...]` (`50403`)
//! field options (`proto/protoarc/derived_index.proto`).

use std::collections::{BTreeMap, BTreeSet};

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorSet,
    field_descriptor_proto::{Label, Type},
};
use protoarc_tree::{DeclaredDerivedIndexKind, DeclaredDerivedIndexSpec, FieldPath};

use crate::proto::{DerivedIndexKind as ProtoDerivedIndexKind, FieldDerivedIndexOptions};

/// Extension field number of `protoarc.derived_index` on `google.protobuf.FieldOptions`.
pub const DERIVED_INDEX_FIELD_OPTION_TAG: u32 = 50_403;

/// Extract all schema-declared [`DeclaredDerivedIndexSpec`] annotations reachable from
/// `root_message_full_name` (e.g. `"protoarc.opensafely.EhrPatientRecord"`) in `fds`.
///
/// Only non-map-entry message paths leading to a `map<K, Message>` or `repeated Message`
/// collection field with a valid `[(protoarc.derived_index) = ...]` option are returned,
/// sorted deterministically by `index_name`.
pub fn extract_derived_index_specs(
    fds: &FileDescriptorSet,
    root_message_full_name: &str,
) -> Vec<DeclaredDerivedIndexSpec> {
    let mut index: BTreeMap<String, DescriptorProto> = BTreeMap::new();
    for file in &fds.file {
        let pkg = file.package.as_deref().unwrap_or("");
        let prefix = if pkg.is_empty() {
            String::new()
        } else {
            format!(".{pkg}")
        };
        for msg in &file.message_type {
            collect_messages(&prefix, msg, &mut index);
        }
    }

    let lookup = if root_message_full_name.starts_with('.') {
        root_message_full_name.to_string()
    } else {
        format!(".{root_message_full_name}")
    };
    let Some(root) = index.get(&lookup) else {
        return Vec::new();
    };
    let mut specs = Vec::new();
    let mut path = Vec::new();
    let mut visiting = BTreeSet::new();
    visiting.insert(lookup);
    walk_message(root, &index, &mut path, &mut visiting, &mut specs);
    specs.sort_by(|a, b| a.index_name.cmp(&b.index_name));
    specs
}

fn collect_messages(
    prefix: &str,
    msg: &DescriptorProto,
    out: &mut BTreeMap<String, DescriptorProto>,
) {
    let name = msg.name.as_deref().unwrap_or("");
    let full = format!("{prefix}.{name}");
    out.insert(full.clone(), msg.clone());
    for nested in &msg.nested_type {
        collect_messages(&full, nested, out);
    }
}

fn walk_message(
    msg: &DescriptorProto,
    index: &BTreeMap<String, DescriptorProto>,
    path: &mut Vec<u32>,
    visiting: &mut BTreeSet<String>,
    out: &mut Vec<DeclaredDerivedIndexSpec>,
) {
    for f in &msg.field {
        let Some(num) = f.number else {
            continue;
        };
        let Ok(tag) = u32::try_from(num) else {
            continue;
        };
        path.push(tag);

        let is_repeated = f.label == Some(Label::LABEL_REPEATED);
        let target_msg = if f.r#type == Some(Type::TYPE_MESSAGE) {
            f.type_name.as_deref().and_then(|tn| index.get(tn))
        } else {
            None
        };
        let is_map_entry = target_msg
            .and_then(|m| m.options.as_option().and_then(|o| o.map_entry))
            .unwrap_or(false);

        if let Some(opts) = decode_field_derived_index_options(f)
            && is_repeated
            && target_msg.is_some()
            && let Some(index_name) = opts.index_name.filter(|s| !s.is_empty())
            && let Some(key_field_number) = opts.key_field_number.filter(|&k| k > 0)
            && let Some(kind) = opts.kind.and_then(|v| v.as_known()).and_then(convert_kind)
        {
            let valid_collection = if is_map_entry {
                target_msg
                    .and_then(|m| m.field.iter().find(|ef| ef.number == Some(2)))
                    .is_some_and(|vf| vf.r#type == Some(Type::TYPE_MESSAGE))
            } else {
                true
            };
            if valid_collection {
                let mut spec = DeclaredDerivedIndexSpec::new(
                    index_name,
                    FieldPath::fields(path),
                    kind,
                    key_field_number,
                );
                if let Some(start) = opts.start_ordinal_field_number.filter(|&n| n > 0) {
                    let end = opts.end_ordinal_field_number.filter(|&n| n > 0);
                    spec = spec.with_ordinal_fields(start, end);
                }
                if let Some(plane) = opts.source_plane.filter(|s| !s.is_empty()) {
                    spec = spec.with_source_plane(plane);
                }
                out.push(spec);
            }
        }

        // Recurse only into singular sub-messages (`collection_path` steps have no subscripts).
        if !is_repeated
            && !is_map_entry
            && let Some(type_name) = f.type_name.as_deref()
            && !visiting.contains(type_name)
            && let Some(sub) = target_msg
        {
            visiting.insert(type_name.to_string());
            walk_message(sub, index, path, visiting, out);
            visiting.remove(type_name);
        }

        path.pop();
    }
}

fn convert_kind(k: ProtoDerivedIndexKind) -> Option<DeclaredDerivedIndexKind> {
    match k {
        ProtoDerivedIndexKind::DERIVED_INDEX_KIND_UNSPECIFIED => None,
        ProtoDerivedIndexKind::CUMULATIVE_COUNT => Some(DeclaredDerivedIndexKind::CumulativeCount),
        ProtoDerivedIndexKind::WINDOWED_INTERVAL_SET => {
            Some(DeclaredDerivedIndexKind::WindowedIntervalSet)
        }
        ProtoDerivedIndexKind::CONCEPT_GROUP_ROLLUP => {
            Some(DeclaredDerivedIndexKind::ConceptGroupRollup)
        }
    }
}

fn decode_field_derived_index_options(
    f: &FieldDescriptorProto,
) -> Option<FieldDerivedIndexOptions> {
    let opts = f.options.as_option()?;
    let wire = opts.encode_to_vec();
    let mut pos = 0usize;
    let mut found: Option<FieldDerivedIndexOptions> = None;
    while pos < wire.len() {
        let key = read_varint(&wire, &mut pos)?;
        let field_no = u32::try_from(key >> 3).ok()?;
        let wire_type = (key & 0x7) as u8;
        match wire_type {
            0 => {
                let _ = read_varint(&wire, &mut pos)?;
            }
            1 => {
                pos = pos.checked_add(8)?;
                if pos > wire.len() {
                    return None;
                }
            }
            2 => {
                let len = usize::try_from(read_varint(&wire, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                if end > wire.len() {
                    return None;
                }
                if field_no == DERIVED_INDEX_FIELD_OPTION_TAG
                    && let Ok(parsed) = FieldDerivedIndexOptions::decode_from_slice(&wire[pos..end])
                {
                    found = Some(parsed);
                }
                pos = end;
            }
            5 => {
                pos = pos.checked_add(4)?;
                if pos > wire.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    found
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        val |= ((b & 0x7f) as u64).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}
