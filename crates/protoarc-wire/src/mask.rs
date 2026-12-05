//! Descriptor-side helpers for `select` and `drop` (core/E5.2.1): the [`FieldKindTable`] the
//! verbs take, built from a message descriptor, and the conversion from the generated
//! `protoarc.Mask`.

use std::collections::BTreeMap;

use buffa_descriptor::{
    DescriptorPool, FieldKind as DescFieldKind, MessageDescriptor, ScalarType, SingularKind,
};
use protoarc_tree::{FieldKind, FieldKindTable, Mask, MessageId, ScalarKind, ValueKind};

use crate::descriptor_path::{PathElement, PathError};
use crate::proto;

/// The field kinds of `desc` and of every message type it reaches, with `desc` as the
/// table's root. Recursive schemas are described once per message type. Real oneofs become
/// [`FieldKind::Oneof`] groups numbered in declaration order; a proto3 `optional` field (a
/// synthetic oneof) is singular.
pub fn field_kinds(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
) -> Result<FieldKindTable, PathError> {
    let mut table = FieldKindTable::new();
    let mut ids: BTreeMap<String, MessageId> = BTreeMap::new();
    ids.insert(desc.full_name().to_string(), table.root());
    let mut pending: Vec<&MessageDescriptor> = vec![desc];
    while let Some(message) = pending.pop() {
        let id = ids[message.full_name()];
        let mut groups: BTreeMap<u16, u32> = BTreeMap::new();
        for field in message.fields() {
            let number = field.number();
            let kind = match field.kind() {
                DescFieldKind::Map { value, .. } => FieldKind::Map(value_kind(
                    pool,
                    &mut table,
                    &mut ids,
                    &mut pending,
                    value,
                )),
                DescFieldKind::List(elem) => FieldKind::List(value_kind(
                    pool,
                    &mut table,
                    &mut ids,
                    &mut pending,
                    elem,
                )),
                DescFieldKind::Singular(sk) => {
                    let value = value_kind(pool, &mut table, &mut ids, &mut pending, sk);
                    match field
                        .oneof_index()
                        .filter(|&idx| !message.oneofs()[idx as usize].is_synthetic())
                    {
                        Some(oneof_idx) => {
                            let next = groups.len() as u32;
                            let group = *groups.entry(oneof_idx).or_insert(next);
                            FieldKind::Oneof { group, value }
                        }
                        None => FieldKind::Singular(value),
                    }
                }
            };
            table.field(id, number, kind).map_err(|e| {
                PathError::Descriptor(format!("field {number} of {}: {e}", message.full_name()))
            })?;
        }
    }
    Ok(table)
}

fn value_kind<'a>(
    pool: &'a DescriptorPool,
    table: &mut FieldKindTable,
    ids: &mut BTreeMap<String, MessageId>,
    pending: &mut Vec<&'a MessageDescriptor>,
    kind: SingularKind,
) -> ValueKind {
    match kind {
        SingularKind::Scalar(ScalarType::Bool) => ValueKind::Scalar(ScalarKind::Bool),
        SingularKind::Scalar(ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32) => {
            ValueKind::Scalar(ScalarKind::Int32)
        }
        SingularKind::Scalar(ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64) => {
            ValueKind::Scalar(ScalarKind::Int64)
        }
        SingularKind::Scalar(ScalarType::Uint32 | ScalarType::Fixed32) => {
            ValueKind::Scalar(ScalarKind::Uint32)
        }
        SingularKind::Scalar(ScalarType::Uint64 | ScalarType::Fixed64) => {
            ValueKind::Scalar(ScalarKind::Uint64)
        }
        SingularKind::Scalar(ScalarType::Float) => ValueKind::Scalar(ScalarKind::Float),
        SingularKind::Scalar(ScalarType::Double) => ValueKind::Scalar(ScalarKind::Double),
        SingularKind::Enum(_) => ValueKind::Scalar(ScalarKind::Enum),
        SingularKind::Scalar(ScalarType::String) => ValueKind::String,
        SingularKind::Scalar(ScalarType::Bytes) => ValueKind::Bytes,
        SingularKind::Message(child_idx) => {
            let child = pool.message(child_idx);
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
    }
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
