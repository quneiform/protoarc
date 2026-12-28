// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Descriptor-side helpers for `select` and `drop`: the [`FieldKindTable`] the
//! verbs take, built from a message descriptor, and the conversion from the generated
//! `protoarc.Mask`.

use std::collections::BTreeMap;

use buffa_descriptor::{
    DescriptorPool, FieldKind as DescFieldKind, MessageDescriptor, ScalarType, SingularKind,
};
use bytes::Bytes;
use protoarc_tree::{
    BlockStore, DecodeOptions, FieldKind, FieldKindTable, Mask, MessageId, ProtoArc, RedactionMode,
    ScalarKind, Selection, StoreError, TreeHash, ValueKind,
};

use crate::descriptor_path::{PathElement, PathError, parse_named_field_path};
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
                DescFieldKind::Map { value, .. } => {
                    FieldKind::Map(value_kind(pool, &mut table, &mut ids, &mut pending, value))
                }
                DescFieldKind::List(elem) => {
                    FieldKind::List(value_kind(pool, &mut table, &mut ids, &mut pending, elem))
                }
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

/// Build a structural [`Mask`] from dot-separated named field paths (such as `"slots[3].key"`,
/// `"shipping.city"`, or `"owners[\"alice\"].weight"`) resolved against `desc` in `pool`.
pub fn mask_from_named_paths(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    select: &[&str],
    drop: &[&str],
) -> Result<Mask, PathError> {
    let parse_all = |list: &[&str]| {
        list.iter()
            .map(|p| parse_named_field_path(pool, desc, p)?.to_structural())
            .collect::<Result<Vec<_>, PathError>>()
    };
    Ok(Mask::new(parse_all(select)?, parse_all(drop)?))
}

/// Host-side projection builder: project an in-memory [`ProtoArc`] down to `select_paths`
/// (dot-separated field names matching e.g. `protoarc-build`'s `ProjectedViewSpec`), replacing
/// untouched siblings with canonical stubs while preserving the v3 root hash.
pub fn project_arc_for_paths(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    arc: &ProtoArc,
    select_paths: &[&str],
) -> Result<Selection, PathError> {
    let kinds = field_kinds(pool, desc)?;
    let mask = mask_from_named_paths(pool, desc, select_paths, &[])?;
    arc.apply(&mask, &kinds)
        .map_err(|e| PathError::InvalidArgument(format!("projection failed: {e}")))
}

/// Host-side projection builder over a store-backed [`ProtoArc`]: hydrates only `select_paths`
/// from `store` and replaces untouched siblings with canonical stubs while preserving the v3
/// root hash.
pub fn project_arc_for_paths_hydrating(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    arc: &ProtoArc,
    select_paths: &[&str],
    store: &dyn BlockStore,
) -> Result<Selection, PathError> {
    let kinds = field_kinds(pool, desc)?;
    let mask = mask_from_named_paths(pool, desc, select_paths, &[])?;
    arc.apply_hydrating(&mask, &kinds, store, &DecodeOptions::untrusted())
        .map_err(|e| PathError::InvalidArgument(format!("hydrating projection failed: {e}")))
}

/// Host-side projection builder starting from a cold `root` hash in `store`: loads only the
/// root block and hydrates `select_paths` into a projected [`Selection`] ready for a generated
/// `ProjectedView` (leaving ungranted sibling blocks unread in `store`).
pub fn project_root_for_paths(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    root: TreeHash,
    store: &dyn BlockStore,
    mode: RedactionMode,
    select_paths: &[&str],
) -> Result<Selection, PathError> {
    let cold = ProtoArc::from_cold(root, store, mode)
        .map_err(|e| PathError::InvalidArgument(format!("cold root load failed: {e}")))?;
    project_arc_for_paths_hydrating(pool, desc, &cold, select_paths, store)
}

/// Portable, self-contained block bundle for handing a host-projected [`ProtoArc`] across a
/// guest or process boundary without leaking ungranted sibling blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedBundle {
    pub root: TreeHash,
    pub mode: RedactionMode,
    pub blocks: BTreeMap<TreeHash, Vec<u8>>,
}

impl ProjectedBundle {
    /// Dehydrate a host-side [`Selection`] into a minimal [`ProjectedBundle`] containing only
    /// the blocks reachable by its materialized paths.
    pub fn from_selection(selection: &Selection) -> Result<Self, PathError> {
        struct Collector(std::sync::Mutex<BTreeMap<TreeHash, Vec<u8>>>);
        impl BlockStore for Collector {
            fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
                let guard = self.0.lock().unwrap();
                Ok(guard
                    .get(hash)
                    .map(|b| Bytes::copy_from_slice(b.as_slice())))
            }
            fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
                let mut guard = self.0.lock().unwrap();
                guard.entry(hash).or_insert_with(|| bytes.to_vec());
                Ok(())
            }
        }

        let collector = Collector(std::sync::Mutex::new(BTreeMap::new()));
        let arc = selection.arc();
        let root = arc
            .dehydrate(&collector)
            .map_err(|e| PathError::InvalidArgument(format!("bundle dehydrate failed: {e}")))?;
        let blocks = collector.0.into_inner().unwrap();
        Ok(Self {
            root,
            mode: arc.mode(),
            blocks,
        })
    }

    /// Verify every block digest on load and hydrate `select_paths` into a hot projected
    /// [`ProtoArc`] ready for `ProjectedView::from_proto_node(arc.root())`.
    pub fn hydrate_for_paths(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        select_paths: &[&str],
    ) -> Result<ProtoArc, PathError> {
        let selection =
            project_root_for_paths(pool, desc, self.root, self, self.mode, select_paths)?;
        Ok(selection.into_arc())
    }
}

impl BlockStore for ProjectedBundle {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        Ok(self
            .blocks
            .get(hash)
            .map(|b| Bytes::copy_from_slice(b.as_slice())))
    }

    fn put(&self, _hash: TreeHash, _bytes: Bytes) -> Result<(), StoreError> {
        Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::ReadOnlyFilesystem,
            "ProjectedBundle is read-only",
        )))
    }
}
