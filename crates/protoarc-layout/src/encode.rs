// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Encodes a [`ProtoNode`] (or a single typed field edit) back into layout bytes or a minimal
//! [`PatchTree`] over [`protoarc_view::Bytes`] (such as `InTree`, `Pages`, or `Derived`).

use std::collections::BTreeSet;

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use protoarc_arcstar::{Refusal as StarRefusal, StarPath, Step};
use protoarc_tree::{
    Bytes as TreeBytes, FieldPath, FieldValue, NodeRef, PatchTree, ProtoNode, Scalar, Subscript,
};
use protoarc_view::Bytes;

use crate::abi::{Leaf, Shape, Struct, UNIT_BITS, lay_out};
use crate::scheme::{LayoutError, LayoutScheme, Rules};

/// Encodes `node` into raw bytes according to `scheme` and `desc`. `desc` must be borrowed from
/// `pool`.
///
/// Exact inverse of [`from_layout`](crate::from_layout): padding and unused bits of a `bit_unit`
/// are written as zero, and every node produced by `from_layout` encodes back to identical bytes
/// (under an ABI) and decodes back to the identical `TreeHash`.
pub fn to_layout(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
) -> Result<Vec<u8>, LayoutError> {
    let root = lay_out(scheme, pool, desc)?;
    let len = usize::try_from(root.bytes).map_err(|_| LayoutError::Node {
        path: StarPath::default(),
        why: format!("structure size {} bytes does not fit in memory", root.bytes),
    })?;
    let (big, high_first, whole) = layout_flags(scheme);
    let mut encoder = Encoder {
        buf: vec![0u8; len],
        big,
        high_first,
        whole,
        path: Vec::new(),
    };
    encoder.message(&root, 0, node)?;
    Ok(encoder.buf)
}

/// Encodes `node` using [`to_layout`] and lowers it into a minimal [`PatchTree`] overwriting the
/// bytes of `bytes` starting at byte offset `at`.
///
/// Works seamlessly across `InTree`, `Pages` (automatically splitting writes that cross page
/// boundaries), and `Derived` byte views.
pub fn patch_layout(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    bytes: &dyn Bytes,
    at: u64,
    node: &ProtoNode,
) -> Result<PatchTree, LayoutError> {
    let raw = to_layout(scheme, pool, desc, node)?;
    patch_bytes(bytes, at, &raw)
}

/// Encodes a single typed field edit at `field_path` inside the structure `desc` at byte offset
/// `at` of `bytes`, returning a minimal [`PatchTree`] that overwrites ONLY the affected bytes.
///
/// Supports scalar integers, wide integers (65..=256 bits), raw byte fields, nested sub-structs,
/// array elements, and sub-byte bit-fields inside a `bit_unit` (read-modify-writing only the
/// enclosing 4-byte unit while preserving sibling bit-fields).
pub fn patch_field(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    bytes: &dyn Bytes,
    at: u64,
    field_path: &FieldPath,
    value: &FieldValue,
) -> Result<PatchTree, LayoutError> {
    if field_path.steps().is_empty() {
        return match value {
            FieldValue::Message(NodeRef::Hot(node)) => {
                patch_layout(scheme, pool, desc, bytes, at, node)
            }
            _ => Err(LayoutError::Node {
                path: StarPath::default(),
                why: "root patch requires a hot Message value".into(),
            }),
        };
    }

    let root = lay_out(scheme, pool, desc)?;
    let (big, high_first, whole) = layout_flags(scheme);

    let mut target_shape: &Shape = &Shape::Message(root);
    let mut bit_offset = 0u64;
    let mut enclosing_unit: Option<u64> = None;
    let mut star_steps = Vec::new();

    for step in field_path.steps() {
        let Shape::Message(st) = target_shape else {
            return Err(LayoutError::Node {
                path: StarPath(star_steps),
                why: format!(
                    "cannot descend into field {} of a non-message",
                    step.field_number
                ),
            });
        };
        let slot = st
            .fields
            .iter()
            .find(|s| s.number == step.field_number)
            .ok_or_else(|| LayoutError::Node {
                path: StarPath(star_steps.clone()),
                why: format!("layout has no field {}", step.field_number),
            })?;
        if whole && st.unit {
            enclosing_unit = Some(bit_offset);
        }
        bit_offset += slot.at;
        star_steps.push(Step::Field(step.field_number));
        if let Some(Subscript::Index(idx)) = step.subscript {
            let Shape::Array { element, count } = &slot.shape else {
                return Err(LayoutError::Node {
                    path: StarPath(star_steps),
                    why: format!("field {} is not a fixed-count array", step.field_number),
                });
            };
            if idx >= *count as usize {
                return Err(LayoutError::Node {
                    path: StarPath(star_steps),
                    why: format!("array index {idx} out of bounds for fixed_count {count}"),
                });
            }
            bit_offset += (idx as u64) * element.bits();
            star_steps.push(Step::Index(idx as u32));
            target_shape = element;
        } else if step.subscript.is_some() {
            return Err(LayoutError::Node {
                path: StarPath(star_steps),
                why: "only integer array subscripts are supported in fixed layouts".into(),
            });
        } else {
            target_shape = &slot.shape;
        }
    }

    // Determine minimal byte window to overwrite.
    let (win_byte_start, win_byte_len, rel_bit_offset, rel_unit, needs_rmw) =
        if let Some(unit_bits) = enclosing_unit {
            (
                unit_bits / 8,
                UNIT_BITS / 8,
                bit_offset - unit_bits,
                Some(0u64),
                true,
            )
        } else {
            let bits = target_shape.bits();
            let start = bit_offset / 8;
            let len = (bit_offset + bits).div_ceil(8) - start;
            let aligned = bit_offset.is_multiple_of(8) && bits.is_multiple_of(8);
            (start, len, bit_offset - start * 8, None, !aligned)
        };

    let write_at = at.checked_add(win_byte_start).ok_or_else(|| {
        LayoutError::Refused(StarRefusal {
            at,
            path: StarPath(star_steps.clone()),
            why: "field byte address overflow".into(),
        })
    })?;
    let write_end = write_at.checked_add(win_byte_len).ok_or_else(|| {
        LayoutError::Refused(StarRefusal {
            at: write_at,
            path: StarPath(star_steps.clone()),
            why: "field byte end overflow".into(),
        })
    })?;

    let buf = if needs_rmw {
        bytes
            .read(write_at..write_end)
            .map_err(|r| {
                LayoutError::Refused(StarRefusal {
                    at: r.at,
                    path: StarPath(star_steps.clone()),
                    why: r.why,
                })
            })?
            .into_owned()
    } else {
        let len = usize::try_from(win_byte_len).map_err(|_| LayoutError::Node {
            path: StarPath(star_steps.clone()),
            why: format!("field size {win_byte_len} bytes does not fit in memory"),
        })?;
        vec![0u8; len]
    };

    let mut encoder = Encoder {
        buf,
        big,
        high_first,
        whole,
        path: star_steps,
    };
    encoder.value(target_shape, rel_bit_offset, rel_unit, value)?;
    patch_bytes(bytes, write_at, &encoder.buf)
}

fn layout_flags(scheme: &LayoutScheme) -> (bool, bool, bool) {
    match &scheme.rules {
        Rules::Abi(abi) => (abi.big == Some(true), abi.high_first == Some(true), true),
        Rules::Placed(_) => (false, false, false),
    }
}

/// Maps a raw byte write at `at..at + data.len()` through `bytes.carrier(...)` into coalesced
/// `PatchTree::insert_byte_overwrite` operations.
pub(crate) fn patch_bytes(
    bytes: &dyn Bytes,
    at: u64,
    data: &[u8],
) -> Result<PatchTree, LayoutError> {
    let end = at.checked_add(data.len() as u64).ok_or_else(|| {
        LayoutError::Refused(StarRefusal {
            at,
            path: StarPath::default(),
            why: "patch range overflow".into(),
        })
    })?;
    if end > bytes.len() {
        return Err(LayoutError::Refused(StarRefusal {
            at: bytes.len(),
            path: StarPath::default(),
            why: format!("patch end {end} exceeds byte source length {}", bytes.len()),
        }));
    }

    let mut runs: Vec<(FieldPath, u64, Vec<u8>)> = Vec::new();
    for (i, &byte) in data.iter().enumerate() {
        let bit_start = (at + i as u64).checked_mul(8).ok_or_else(|| {
            LayoutError::Refused(StarRefusal {
                at: at + i as u64,
                path: StarPath::default(),
                why: "bit address overflow".into(),
            })
        })?;
        let region = bytes.carrier(bit_start..bit_start + 8);
        let mut iter = region.iter();
        let (Some((path, bits)), None) = (iter.next(), iter.next()) else {
            return Err(LayoutError::Node {
                path: StarPath::default(),
                why: format!(
                    "byte at offset {} does not map to a single tree path",
                    at + i as u64
                ),
            });
        };
        if !bits.start.is_multiple_of(8) || bits.end != bits.start + 8 {
            return Err(LayoutError::Node {
                path: StarPath::default(),
                why: format!(
                    "byte at offset {} is not byte-aligned in carrier",
                    at + i as u64
                ),
            });
        }
        let target_offset = bits.start / 8;
        if let Some((last_path, last_start, last_buf)) = runs.last_mut()
            && last_path == path
            && *last_start + last_buf.len() as u64 == target_offset
        {
            last_buf.push(byte);
        } else {
            runs.push((path.clone(), target_offset, vec![byte]));
        }
    }

    let mut patch = PatchTree::new();
    for (path, offset, buf) in runs {
        patch
            .insert_byte_overwrite(path, offset, TreeBytes::from(buf))
            .map_err(|e| LayoutError::Node {
                path: StarPath::default(),
                why: format!("failed to build byte overwrite patch: {e}"),
            })?;
    }
    Ok(patch)
}

struct Encoder {
    buf: Vec<u8>,
    big: bool,
    high_first: bool,
    whole: bool,
    path: Vec<Step>,
}

impl Encoder {
    fn error(&self, why: impl Into<String>) -> LayoutError {
        LayoutError::Node {
            path: StarPath(self.path.clone()),
            why: why.into(),
        }
    }

    fn message(
        &mut self,
        message: &Struct,
        base: u64,
        node: &ProtoNode,
    ) -> Result<(), LayoutError> {
        let known: BTreeSet<u32> = message.fields.iter().map(|s| s.number).collect();
        for &number in node.fields().keys() {
            if !known.contains(&number) {
                self.path.push(Step::Field(number));
                let err = self.error("field is not part of this layout");
                self.path.pop();
                return Err(err);
            }
        }
        let unit = (self.whole && message.unit).then_some(base);
        for slot in &message.fields {
            self.path.push(Step::Field(slot.number));
            match node.get_field(slot.number) {
                Some(val) => {
                    self.value(&slot.shape, base + slot.at, unit, val)?;
                }
                None => {
                    if slot.implicit {
                        // Implicit-presence scalar defaults to 0 (already zeroed in fresh buffer,
                        // or explicitly zeroed in read-modify-write buffers).
                        self.zero_shape(&slot.shape, base + slot.at, unit)?;
                    } else if let Shape::Message(inner) = &slot.shape {
                        // Nested message omitted -> encode empty default message if all its fields
                        // are implicit/default; otherwise fail cleanly.
                        let empty = ProtoNode::new(
                            protoarc_tree::RedactionMode::None,
                            Default::default(),
                            Vec::new(),
                        );
                        self.message(inner, base + slot.at, &empty)?;
                    } else {
                        self.zero_shape(&slot.shape, base + slot.at, unit)?;
                    }
                }
            }
            self.path.pop();
        }
        Ok(())
    }

    fn zero_shape(&mut self, shape: &Shape, at: u64, unit: Option<u64>) -> Result<(), LayoutError> {
        match shape {
            Shape::Leaf { leaf, storage } => match leaf {
                Leaf::Raw => {
                    let place = self.place(at, *storage, unit);
                    let start = place.start as usize;
                    let end = start + place.len as usize;
                    self.buf[start..end].fill(0);
                    Ok(())
                }
                Leaf::Int { .. } => {
                    let place = self.place(at, *storage, unit);
                    let slice =
                        &mut self.buf[place.start as usize..(place.start + place.len) as usize];
                    for k in 0..*storage {
                        place.set_bit(slice, k, false);
                    }
                    Ok(())
                }
            },
            Shape::Message(inner) => {
                let empty = ProtoNode::new(
                    protoarc_tree::RedactionMode::None,
                    Default::default(),
                    Vec::new(),
                );
                self.message(inner, at, &empty)
            }
            Shape::Array { .. } => Err(self.error("missing required fixed_count array field")),
        }
    }

    fn value(
        &mut self,
        shape: &Shape,
        at: u64,
        unit: Option<u64>,
        val: &FieldValue,
    ) -> Result<(), LayoutError> {
        match shape {
            Shape::Message(message) => match val {
                FieldValue::Message(NodeRef::Hot(node)) => self.message(message, at, node),
                FieldValue::Message(NodeRef::Cold(_)) => {
                    Err(self.error("cold child message cannot be encoded without hydration"))
                }
                _ => Err(self.error("expected a Message value")),
            },
            Shape::Array { element, count } => match val {
                FieldValue::Repeated(entries) => {
                    if entries.len() != *count as usize {
                        return Err(self.error(format!(
                            "expected {} array entries, got {}",
                            count,
                            entries.len()
                        )));
                    }
                    for (i, entry) in entries.iter().enumerate() {
                        self.path.push(Step::Index(i as u32));
                        let entry_at = at + (i as u64) * element.bits();
                        self.value(element, entry_at, unit, entry)?;
                        self.path.pop();
                    }
                    Ok(())
                }
                _ => Err(self.error("expected a Repeated value for fixed_count array")),
            },
            Shape::Leaf { leaf, storage } => {
                let place = self.place(at, *storage, unit);
                let slice = &mut self.buf[place.start as usize..(place.start + place.len) as usize];
                match leaf {
                    Leaf::Raw => match val {
                        FieldValue::Bytes(bytes) => {
                            if bytes.len() as u64 * 8 != *storage {
                                return Err(self.error(format!(
                                    "expected {} raw bytes, got {}",
                                    storage / 8,
                                    bytes.len()
                                )));
                            }
                            slice.copy_from_slice(bytes);
                            Ok(())
                        }
                        _ => Err(self.error("expected Bytes for raw layout field")),
                    },
                    Leaf::Int {
                        bits,
                        signed,
                        narrow32,
                    } => encode_int(&place, slice, *bits, *storage, *signed, *narrow32, val)
                        .map_err(|why| self.error(why)),
                }
            }
        }
    }

    fn place(&self, at: u64, storage: u64, unit: Option<u64>) -> Place {
        match unit {
            Some(base) => Place {
                start: base / 8,
                len: UNIT_BITS / 8,
                low: match self.high_first {
                    true => UNIT_BITS - (at - base) - storage,
                    false => at - base,
                },
                big: self.big,
            },
            None => Place {
                start: at / 8,
                len: (at + storage).div_ceil(8) - at / 8,
                low: at % 8,
                big: self.big,
            },
        }
    }
}

struct Place {
    start: u64,
    len: u64,
    low: u64,
    big: bool,
}

impl Place {
    fn index(&self, bytes_len: usize, k: u64) -> usize {
        let i = ((self.low + k) / 8) as usize;
        if self.big { bytes_len - 1 - i } else { i }
    }

    fn set_bit(&self, bytes: &mut [u8], k: u64, bit: bool) {
        let idx = self.index(bytes.len(), k);
        let shift = (self.low + k) % 8;
        if bit {
            bytes[idx] |= 1 << shift;
        } else {
            bytes[idx] &= !(1 << shift);
        }
    }
}

fn encode_int(
    place: &Place,
    slice: &mut [u8],
    bits: u64,
    storage: u64,
    signed: bool,
    narrow32: bool,
    val: &FieldValue,
) -> Result<(), String> {
    if bits > 64 {
        let FieldValue::Bytes(bytes) = val else {
            return Err(format!("expected Bytes for {bits}-bit integer"));
        };
        let expected_len = bits.div_ceil(8) as usize;
        if bytes.len() != expected_len {
            return Err(format!(
                "expected {expected_len} big-endian bytes for {bits}-bit integer, got {}",
                bytes.len()
            ));
        }
        let bit_at = |k: u64| -> bool {
            let byte_from_lsb = (k / 8) as usize;
            let byte = bytes[bytes.len() - 1 - byte_from_lsb];
            (byte >> (k % 8)) & 1 == 1
        };
        let fill = signed && bit_at(bits - 1);
        for k in bits..(expected_len as u64 * 8) {
            if bit_at(k) != fill {
                return Err(format!(
                    "wide integer value overflows declared width of {bits} bits"
                ));
            }
        }
        for k in 0..storage {
            let bit = if k < bits { bit_at(k) } else { fill };
            place.set_bit(slice, k, bit);
        }
        return Ok(());
    }

    let (raw_u64, fill) = match (signed, narrow32, val) {
        (false, true, FieldValue::Scalar(Scalar::Uint32(v))) => {
            let v64 = u64::from(*v);
            if bits < 32 && v64 >= (1u64 << bits) {
                return Err(format!("unsigned value {v} does not fit in {bits} bits"));
            }
            (v64, false)
        }
        (false, false, FieldValue::Scalar(Scalar::Uint64(v))) => {
            if bits < 64 && *v >= (1u64 << bits) {
                return Err(format!("unsigned value {v} does not fit in {bits} bits"));
            }
            (*v, false)
        }
        (true, true, FieldValue::Scalar(Scalar::Int32(v))) => {
            let v64 = i64::from(*v);
            if bits < 32 {
                let min = -(1i64 << (bits - 1));
                let max = (1i64 << (bits - 1)) - 1;
                if v64 < min || v64 > max {
                    return Err(format!("signed value {v} does not fit in {bits} bits"));
                }
            }
            (v64.cast_unsigned(), *v < 0)
        }
        (true, false, FieldValue::Scalar(Scalar::Int64(v))) => {
            if bits < 64 {
                let min = -(1i64 << (bits - 1));
                let max = (1i64 << (bits - 1)) - 1;
                if *v < min || *v > max {
                    return Err(format!("signed value {v} does not fit in {bits} bits"));
                }
            }
            (v.cast_unsigned(), *v < 0)
        }
        (false, true, _) => return Err("expected Scalar::Uint32 for unsigned 32-bit field".into()),
        (false, false, _) => return Err("expected Scalar::Uint64 for unsigned 64-bit field".into()),
        (true, true, _) => return Err("expected Scalar::Int32 for signed 32-bit field".into()),
        (true, false, _) => return Err("expected Scalar::Int64 for signed 64-bit field".into()),
    };

    for k in 0..storage {
        let bit = if k < bits {
            ((raw_u64 >> k) & 1) == 1
        } else {
            fill
        };
        place.set_bit(slice, k, bit);
    }
    Ok(())
}
