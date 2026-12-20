// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Descriptor extraction for schema-declared `[(protoarc.sieve) = ...]` field options.

use std::collections::{BTreeMap, BTreeSet};

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorSet, field_descriptor_proto::Type,
};
use protoarc_tree::UseClassSieve;

use crate::proto::FieldSieveOptions;

/// Extension field number of `protoarc.sieve` on `google.protobuf.FieldOptions`.
pub const SIEVE_FIELD_OPTION_TAG: u32 = 50_401;

/// Build a [`UseClassSieve`] for `root_message_full_name` (e.g. `"protoarc.opensafely.EhrPatientRecord"`)
/// by walking all reachable message and map-value descriptors in `fds` and decoding any
/// `[(protoarc.sieve) = { use_classes: [...], require_epoch_salt: ... }]` annotations.
pub fn extract_use_class_sieve(
    fds: &FileDescriptorSet,
    root_message_full_name: &str,
) -> Option<UseClassSieve> {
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
    let root = index.get(&lookup)?;
    let mut sieve = UseClassSieve::new();
    let mut path = Vec::new();
    let mut visiting = BTreeSet::new();
    visiting.insert(lookup.clone());
    walk_message(root, &index, &mut path, &mut visiting, &mut sieve);
    Some(sieve)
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
    sieve: &mut UseClassSieve,
) {
    for f in &msg.field {
        let Some(num) = f.number else {
            continue;
        };
        let Ok(tag) = u32::try_from(num) else {
            continue;
        };
        path.push(tag);

        if let Some(opts) = decode_field_sieve_options(f) {
            let classes: Vec<&str> = opts.use_classes.iter().map(String::as_str).collect();
            sieve.register_path(path, classes, opts.require_epoch_salt);
        }

        if f.r#type == Some(Type::TYPE_MESSAGE)
            && let Some(type_name) = f.type_name.as_deref()
            && let Some(target) = index.get(type_name)
        {
            let is_map_entry = target
                .options
                .as_option()
                .and_then(|o| o.map_entry)
                .unwrap_or(false);
            if is_map_entry {
                // For `map<K, MessageV>`, `ProjectionMask` applies the sub-mask at `[map_field, v_field]`.
                if let Some(val_f) = target.field.iter().find(|ef| ef.number == Some(2))
                    && val_f.r#type == Some(Type::TYPE_MESSAGE)
                    && let Some(val_type) = val_f.type_name.as_deref()
                    && !visiting.contains(val_type)
                    && let Some(val_msg) = index.get(val_type)
                {
                    visiting.insert(val_type.to_string());
                    walk_message(val_msg, index, path, visiting, sieve);
                    visiting.remove(val_type);
                }
            } else if !visiting.contains(type_name) {
                visiting.insert(type_name.to_string());
                walk_message(target, index, path, visiting, sieve);
                visiting.remove(type_name);
            }
        }

        path.pop();
    }
}

fn decode_field_sieve_options(f: &FieldDescriptorProto) -> Option<FieldSieveOptions> {
    let opts = f.options.as_option()?;
    let wire = opts.encode_to_vec();
    let mut pos = 0usize;
    let mut found: Option<FieldSieveOptions> = None;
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
                if field_no == SIEVE_FIELD_OPTION_TAG
                    && let Ok(parsed) = FieldSieveOptions::decode_from_slice(&wire[pos..end])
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
