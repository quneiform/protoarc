// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict Ethereum Beacon Chain SSZ container views over [`Bytes`].
//!
//! Because SSZ fixed fields live at compile-time-known offsets, [`read_fixed_field`] reads
//! **strictly those exact bytes** via `Bytes::has` + `Bytes::read` without touching sibling
//! fields or the end of the container. Variable fields validate strictly ascending 4-byte
//! little-endian offsets starting at `fixed_size` and bounded by container length.

use std::collections::BTreeMap;

use protoarc_tree::{FieldPath, FieldValue, ProtoNode, RedactionMode};

use crate::{ByteRegion, Bytes, Derived, Part, Piece, Read, Refusal, Traced, View};

/// Whether an SSZ container field is inline fixed-width or indirect variable-width (4-byte LE offset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SszFieldKind {
    Fixed(usize),
    Variable,
}

impl SszFieldKind {
    /// Bytes occupied in the container's fixed header section.
    pub const fn fixed_slot_bytes(self) -> usize {
        match self {
            Self::Fixed(n) => n,
            Self::Variable => 4,
        }
    }
}

/// One field entry inside an [`SszContainerSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SszFieldSpec {
    pub field_number: u32,
    pub kind: SszFieldKind,
}

/// Declarative SSZ container layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SszContainerSpec {
    pub fields: Vec<SszFieldSpec>,
}

impl SszContainerSpec {
    pub fn new(fields: Vec<SszFieldSpec>) -> Self {
        Self { fields }
    }

    /// Total byte size of the container's fixed section.
    pub fn fixed_size(&self) -> usize {
        self.fields.iter().map(|f| f.kind.fixed_slot_bytes()).sum()
    }

    /// Byte offset and byte width of a fixed field in the fixed section, if present.
    pub fn fixed_field_offset(&self, field_number: u32) -> Option<(u64, usize)> {
        let mut offset = 0usize;
        for f in &self.fields {
            if f.field_number == field_number {
                return match f.kind {
                    SszFieldKind::Fixed(n) => Some((offset as u64, n)),
                    SszFieldKind::Variable => None,
                };
            }
            offset += f.kind.fixed_slot_bytes();
        }
        None
    }
}

/// Field numbers for [`beacon_block_header_spec`] (`BeaconBlockHeader`, 112 bytes fixed).
pub mod beacon_header {
    pub const SLOT: u32 = 1;
    pub const PROPOSER_INDEX: u32 = 2;
    pub const PARENT_ROOT: u32 = 3;
    pub const STATE_ROOT: u32 = 4;
    pub const BODY_ROOT: u32 = 5;
}

/// Standard Ethereum Consensus `BeaconBlockHeader` SSZ layout (112 bytes fixed:
/// `slot: uint64`, `proposer_index: uint64`, `parent_root: Bytes32`, `state_root: Bytes32`,
/// `body_root: Bytes32`).
pub fn beacon_block_header_spec() -> SszContainerSpec {
    SszContainerSpec::new(vec![
        SszFieldSpec {
            field_number: beacon_header::SLOT,
            kind: SszFieldKind::Fixed(8),
        },
        SszFieldSpec {
            field_number: beacon_header::PROPOSER_INDEX,
            kind: SszFieldKind::Fixed(8),
        },
        SszFieldSpec {
            field_number: beacon_header::PARENT_ROOT,
            kind: SszFieldKind::Fixed(32),
        },
        SszFieldSpec {
            field_number: beacon_header::STATE_ROOT,
            kind: SszFieldKind::Fixed(32),
        },
        SszFieldSpec {
            field_number: beacon_header::BODY_ROOT,
            kind: SszFieldKind::Fixed(32),
        },
    ])
}

/// Read a single fixed-width SSZ field in `O(1)` without reading any sibling field or the
/// container's total length.
///
/// The returned `Part.read` and `Read.read` cover **strictly** `[offset*8 .. (offset + width)*8)`!
pub fn read_fixed_field(
    bytes: &dyn Bytes,
    spec: &SszContainerSpec,
    field_number: u32,
) -> Read<(Vec<u8>, Part)> {
    let traced = Traced::new(bytes);
    let outcome = read_fixed_field_inner(&traced, spec, field_number);
    Read {
        outcome,
        read: traced.into_region(),
    }
}

fn read_fixed_field_inner(
    bytes: &dyn Bytes,
    spec: &SszContainerSpec,
    field_number: u32,
) -> Result<(Vec<u8>, Part), Refusal> {
    let Some((offset, width)) = spec.fixed_field_offset(field_number) else {
        return Err(Refusal::new(
            0,
            format!("field #{field_number} is not a fixed SSZ field in spec"),
        ));
    };
    let end = offset
        .checked_add(width as u64)
        .ok_or_else(|| Refusal::new(offset, "SSZ field offset overflow"))?;
    if !bytes.has(end) {
        return Err(Refusal::new(
            offset,
            format!("SSZ container shorter than required fixed field end {end}"),
        ));
    }
    let raw = bytes.read(offset..end)?.into_owned();
    let bits = offset * 8..end * 8;
    let part = Part {
        carrier: bytes.carrier(bits.clone()),
        read: bytes.read_region(bits),
    };
    Ok((raw, part))
}

/// Decode an entire SSZ container according to `spec` into a [`View`] with exact per-field
/// `carrier` and `read` [`ByteRegion`]s.
///
/// Fixed fields carry **disjoint** `read` regions (strictly their own bytes!), while variable
/// fields record their 4-byte offset slot + the next offset slot (or container end) + their
/// payload bytes.
pub fn decode(bytes: &dyn Bytes, spec: &SszContainerSpec) -> Read<View> {
    let traced = Traced::new(bytes);
    let outcome = decode_inner(&traced, spec);
    Read {
        outcome,
        read: traced.into_region(),
    }
}

fn decode_inner(bytes: &dyn Bytes, spec: &SszContainerSpec) -> Result<View, Refusal> {
    let total = bytes.len();
    let fixed_size = spec.fixed_size() as u64;
    let has_variable = spec
        .fields
        .iter()
        .any(|f| matches!(f.kind, SszFieldKind::Variable));
    if !has_variable && total != fixed_size {
        return Err(Refusal::new(
            total.min(fixed_size),
            format!("fixed SSZ container expected {fixed_size} bytes, got {total}"),
        ));
    }
    if total < fixed_size {
        return Err(Refusal::new(
            total,
            format!("SSZ container shorter than fixed section ({total} < {fixed_size})"),
        ));
    }

    let mut fields = BTreeMap::new();
    let mut parts = BTreeMap::new();
    let mut shape = ByteRegion::new();
    let mut var_slots: Vec<(u32, u64, u64)> = Vec::new();

    let mut offset = 0u64;
    for f in &spec.fields {
        match f.kind {
            SszFieldKind::Fixed(width) => {
                let end = offset + width as u64;
                let raw = bytes.read(offset..end)?.into_owned();
                let bits = offset * 8..end * 8;
                fields.insert(f.field_number, FieldValue::Bytes(raw.into()));
                parts.insert(
                    FieldPath::fields(&[f.field_number]),
                    Part {
                        carrier: bytes.carrier(bits.clone()),
                        read: bytes.read_region(bits),
                    },
                );
                offset = end;
            }
            SszFieldKind::Variable => {
                let slot_end = offset + 4;
                let raw_off = bytes.read(offset..slot_end)?;
                let target = u64::from(u32::from_le_bytes([
                    raw_off[0], raw_off[1], raw_off[2], raw_off[3],
                ]));
                shape.add_all(&bytes.read_region(offset * 8..slot_end * 8));
                var_slots.push((f.field_number, offset, target));
                offset = slot_end;
            }
        }
    }

    if let Some(&(_, first_slot, first_off)) = var_slots.first()
        && first_off != fixed_size
    {
        return Err(Refusal::new(
            first_slot,
            format!("first SSZ variable offset {first_off} must equal fixed_size {fixed_size}"),
        ));
    }

    for (i, &(fnum, slot_pos, start)) in var_slots.iter().enumerate() {
        let (end, end_reg) = if let Some(&(_, next_slot, next_off)) = var_slots.get(i + 1) {
            (
                next_off,
                bytes.read_region(next_slot * 8..(next_slot + 4) * 8),
            )
        } else {
            (total, bytes.read_region(total * 8..total * 8 + 1))
        };
        if start > end || end > total {
            return Err(Refusal::new(
                slot_pos,
                format!("non-monotonic or out-of-bounds SSZ variable range {start}..{end}"),
            ));
        }
        let raw = bytes.read(start..end)?.into_owned();
        let mut read = bytes.read_region(slot_pos * 8..(slot_pos + 4) * 8);
        read.add_all(&end_reg);
        read.add_all(&bytes.read_region(start * 8..end * 8));
        fields.insert(fnum, FieldValue::Bytes(raw.into()));
        parts.insert(
            FieldPath::fields(&[fnum]),
            Part {
                carrier: bytes.carrier(start * 8..end * 8),
                read,
            },
        );
    }

    Ok(View {
        node: ProtoNode::new(RedactionMode::None, fields, Vec::new()),
        parts,
        shape,
        rest: ByteRegion::new(),
    })
}

/// Extract a variable SSZ field as a [`Derived`] byte source so nested SSZ containers/lists
/// compose with tracked regions.
///
/// Validates the exact same container offset invariants as [`decode`] (fixed size, first
/// variable offset equals `fixed_size`, and all variable offsets monotonic and within bounds)
/// so the extractor never accepts inputs that [`decode`] refuses.
pub fn variable_field_bytes<'a>(
    bytes: &'a dyn Bytes,
    spec: &SszContainerSpec,
    field_number: u32,
) -> Result<Derived<'a>, Refusal> {
    let total = bytes.len();
    let fixed_size = spec.fixed_size() as u64;
    if total < fixed_size {
        return Err(Refusal::new(total, "SSZ container shorter than fixed size"));
    }
    let mut offset = 0u64;
    let mut var_slots = Vec::new();
    let mut because = ByteRegion::new();
    for f in &spec.fields {
        match f.kind {
            SszFieldKind::Fixed(w) => offset += w as u64,
            SszFieldKind::Variable => {
                let raw = bytes.read(offset..offset + 4)?;
                let target = u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
                because.add_all(&bytes.read_region(offset * 8..(offset + 4) * 8));
                var_slots.push((f.field_number, offset, target));
                offset += 4;
            }
        }
    }
    let Some(&(_, first_slot, first_off)) = var_slots.first() else {
        return Err(Refusal::new(
            0,
            format!("field #{field_number} is not a variable SSZ field"),
        ));
    };
    if first_off != fixed_size {
        return Err(Refusal::new(
            first_slot,
            format!("first SSZ variable offset {first_off} must equal fixed_size {fixed_size}"),
        ));
    }
    // Validate monotonicity and total-length bounds across ALL variable fields.
    for i in 0..var_slots.len() {
        let (_, slot_pos, start) = var_slots[i];
        let end = var_slots.get(i + 1).map_or(total, |&(_, _, next)| next);
        if start > end || end > total {
            return Err(Refusal::new(
                slot_pos,
                format!("non-monotonic or out-of-bounds SSZ variable range {start}..{end}"),
            ));
        }
    }
    because.add_all(&bytes.read_region(total * 8..total * 8 + 1));

    let pos = var_slots
        .iter()
        .position(|&(f, _, _)| f == field_number)
        .ok_or_else(|| {
            Refusal::new(
                0,
                format!("field #{field_number} is not a variable SSZ field"),
            )
        })?;
    let (_, _, start) = var_slots[pos];
    let end = var_slots.get(pos + 1).map_or(total, |&(_, _, next)| next);
    let raw = bytes.read(start..end)?.into_owned();
    let len = raw.len() as u64;
    let pieces = if len == 0 {
        Vec::new()
    } else {
        vec![Piece {
            bytes: 0..len,
            from: start..end,
            unit: (1, 1),
            because: because.clone(),
        }]
    };
    Derived::new(bytes, raw, pieces, because)
}
