//! Descriptor-side helpers for `select` and `drop` (core/E5.2.1): the [`FieldKindTable`] the
//! verbs take, built from a message descriptor, and the conversion from the generated
//! `protoarc.Mask`.

use std::collections::BTreeMap;

use buffa_reflect::{Kind, MessageDescriptor};
use protoarc_tree::{FieldKind, FieldKindTable, Mask, MessageId, ScalarKind, ValueKind};

use crate::descriptor_path::{PathElement, PathError};
use crate::proto;

/// The field kinds of `desc` and of every message type it reaches, with `desc` as the
/// table's root. Recursive schemas are described once per message type. Real oneofs become
/// [`FieldKind::Oneof`] groups numbered in declaration order; a proto3 `optional` field (a
/// synthetic oneof) is singular.
pub fn field_kinds(desc: &MessageDescriptor) -> Result<FieldKindTable, PathError> {
    let mut table = FieldKindTable::new();
    let mut ids: BTreeMap<String, MessageId> = BTreeMap::new();
    ids.insert(desc.full_name().to_string(), table.root());
    let mut pending = vec![desc.clone()];
    while let Some(message) = pending.pop() {
        let id = ids[message.full_name()];
        let mut groups: BTreeMap<String, u32> = BTreeMap::new();
        for field in message.fields() {
            let number = field.number();
            let kind = if field.is_map() {
                let Kind::Message(entry) = field.kind() else {
                    return Err(PathError::Descriptor(format!(
                        "map field {number} of {} has no entry message",
                        message.full_name()
                    )));
                };
                let value = entry.get_field_by_number(2).ok_or_else(|| {
                    PathError::Descriptor(format!(
                        "map entry {} has no value field",
                        entry.full_name()
                    ))
                })?;
                FieldKind::Map(value_kind(
                    &mut table,
                    &mut ids,
                    &mut pending,
                    value.kind(),
                )?)
            } else if field.is_list() {
                FieldKind::List(value_kind(
                    &mut table,
                    &mut ids,
                    &mut pending,
                    field.kind(),
                )?)
            } else {
                let value = value_kind(&mut table, &mut ids, &mut pending, field.kind())?;
                match field.containing_oneof().filter(|o| !o.is_synthetic()) {
                    Some(oneof) => {
                        let next = groups.len() as u32;
                        let group = *groups.entry(oneof.full_name().to_string()).or_insert(next);
                        FieldKind::Oneof { group, value }
                    }
                    None => FieldKind::Singular(value),
                }
            };
            table.field(id, number, kind).map_err(|e| {
                PathError::Descriptor(format!("field {number} of {}: {e}", message.full_name()))
            })?;
        }
    }
    Ok(table)
}

fn value_kind(
    table: &mut FieldKindTable,
    ids: &mut BTreeMap<String, MessageId>,
    pending: &mut Vec<MessageDescriptor>,
    kind: Kind,
) -> Result<ValueKind, PathError> {
    Ok(match kind {
        Kind::Bool => ValueKind::Scalar(ScalarKind::Bool),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => ValueKind::Scalar(ScalarKind::Int32),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => ValueKind::Scalar(ScalarKind::Int64),
        Kind::Uint32 | Kind::Fixed32 => ValueKind::Scalar(ScalarKind::Uint32),
        Kind::Uint64 | Kind::Fixed64 => ValueKind::Scalar(ScalarKind::Uint64),
        Kind::Float => ValueKind::Scalar(ScalarKind::Float),
        Kind::Double => ValueKind::Scalar(ScalarKind::Double),
        Kind::Enum(_) => ValueKind::Scalar(ScalarKind::Enum),
        Kind::String => ValueKind::String,
        Kind::Bytes => ValueKind::Bytes,
        Kind::Message(child) => {
            let id = match ids.get(child.full_name()) {
                Some(id) => *id,
                None => {
                    let id = table.message();
                    ids.insert(child.full_name().to_string(), id);
                    pending.push(child);
                    id
                }
            };
            ValueKind::Message(id)
        }
        other => {
            return Err(PathError::Unsupported(format!(
                "field kind {other:?} has no FieldKindTable form"
            )));
        }
    })
}

/// The in-memory [`Mask`] for a generated `protoarc.Mask`. Each path converts as
/// [`PathElement::from_proto_path`] and [`PathElement::to_structural`] do, so unknown fields
/// and elements without a positive `field_number` are refused; `field_name` and the type
/// cross-check fields are not used by the verbs.
pub fn mask_from_proto(mask: &proto::Mask) -> Result<Mask, PathError> {
    if !mask.__buffa_unknown_fields.is_empty() {
        return Err(PathError::UnknownFields {
            field_number: None,
            message: "Mask".to_string(),
        });
    }
    let paths = |list: &[proto::FieldPath]| {
        list.iter()
            .map(|p| PathElement::to_structural(&PathElement::from_proto_path(p)?))
            .collect::<Result<Vec<_>, PathError>>()
    };
    Ok(Mask::new(paths(&mask.select)?, paths(&mask.drop)?))
}
