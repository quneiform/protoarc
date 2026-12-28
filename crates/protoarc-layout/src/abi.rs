// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sizes and offsets: a message descriptor and a scheme become a [`Struct`].

use std::collections::HashMap;
use std::rc::Rc;

use buffa::editions::FieldPresence;
use buffa_descriptor::{
    DescriptorPool, FieldDescriptor, FieldKind, MessageDescriptor, MessageIndex, ScalarType,
    SingularKind,
};
use protoarc_arcstar::{Facts, Kind, field_facts, field_padding, is_bit_unit, message_align};
use protoarc_tree::store::DEFAULT_MAX_DECODE_DEPTH;

use crate::scheme::{AbiRules, LayoutError, LayoutScheme, PlacedMessage, Rules};

/// Bits in the storage unit of a `bit_unit` message.
pub(crate) const UNIT_BITS: u64 = 32;

/// The size in bytes of the structure `desc` describes. `desc` must be borrowed from `pool`.
pub fn size_of(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
) -> Result<u64, LayoutError> {
    Ok(lay_out(scheme, pool, desc)?.bytes)
}

/// The offset in bits of field `number` in the structure `desc` describes. `desc` must be
/// borrowed from `pool`.
///
/// Inside a `bit_unit` message under an ABI, bits count in the ABI's bit-field order: from the
/// unit's low bit or from its high bit.
pub fn offset_of(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    number: u32,
) -> Result<u64, LayoutError> {
    let layout = lay_out(scheme, pool, desc)?;
    let slot = layout.fields.iter().find(|slot| slot.number == number);
    slot.map(|slot| slot.at)
        .ok_or_else(|| LayoutError::Lowering(format!("{} has no field {number}", desc.full_name())))
}

/// The layout of one message. Its size in bits fits in a `u64`.
#[derive(Debug)]
pub(crate) struct Struct {
    pub bytes: u64,
    align: u64,
    /// Bit-fields in one 32-bit unit.
    pub unit: bool,
    /// Levels of nested messages, this one included.
    height: usize,
    /// By offset, without overlaps. Never empty.
    pub fields: Vec<Slot>,
}

#[derive(Debug)]
pub(crate) struct Slot {
    pub number: u32,
    /// The field has implicit presence, so a default value is the same as none.
    pub implicit: bool,
    /// Bit offset in the message.
    pub at: u64,
    pub shape: Shape,
}

#[derive(Clone, Debug)]
pub(crate) enum Shape {
    Leaf { leaf: Leaf, storage: u64 },
    Message(Rc<Struct>),
    Array { element: Box<Shape>, count: u32 },
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Leaf {
    /// At most as wide as its storage.
    /// `narrow32`: true for 32-bit proto scalars (`uint32`/`fixed32`/`sint32`/`int32`/`sfixed32`),
    /// which decode to `Scalar::Uint32` / `Scalar::Int32`.
    Int {
        bits: u64,
        signed: bool,
        narrow32: bool,
    },
    /// Uninterpreted whole bytes.
    Raw,
}

impl Shape {
    /// Size in bits, never 0. An array's product was checked when it was built.
    pub fn bits(&self) -> u64 {
        match self {
            Self::Leaf { storage, .. } => *storage,
            Self::Message(message) => message.bytes * 8,
            Self::Array { element, count } => element.bits() * u64::from(*count),
        }
    }
}

/// What the schema says about one field or array entry, before any layout.
enum Want {
    Int {
        bits: u64,
        signed: bool,
        narrow32: bool,
    },
    Long {
        signed: bool,
        narrow32: bool,
    },
    Pointer,
    /// A native Protobuf integer without an explicit `bits` fact: defaults to 32 or 64 bits under
    /// an ABI, or takes the stated `bit_size` under a `Placement`.
    AnyInt {
        signed: bool,
        narrow32: bool,
    },
    /// Bytes whose number the schema does not state.
    Raw,
    Message(MessageIndex),
}

pub(crate) fn lay_out(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
) -> Result<Rc<Struct>, LayoutError> {
    // Field kinds hold indices into their own pool. In another pool an index names some other
    // message or none.
    let index = pool
        .message_index(desc.full_name())
        .filter(|index| std::ptr::eq(pool.message(*index), desc))
        .ok_or_else(|| {
            LayoutError::Lowering(format!("{} is not from this pool", desc.full_name()))
        })?;
    let mut builder = Builder {
        rules: &scheme.rules,
        pool,
        done: HashMap::new(),
        open: Vec::new(),
    };
    builder.message(index)
}

struct Builder<'a> {
    rules: &'a Rules,
    pool: &'a DescriptorPool,
    done: HashMap<MessageIndex, Rc<Struct>>,
    /// The messages being laid out, outermost first.
    open: Vec<MessageIndex>,
}

impl Builder<'_> {
    fn message(&mut self, index: MessageIndex) -> Result<Rc<Struct>, LayoutError> {
        if let Some(done) = self.done.get(&index) {
            return Ok(Rc::clone(done));
        }
        let desc = self.pool.message(index);
        if self.open.contains(&index) {
            return Err(message_error(desc, "the message contains itself"));
        }
        if self.open.len() >= DEFAULT_MAX_DECODE_DEPTH {
            return Err(too_deep(desc));
        }
        if desc.fields().is_empty() {
            return Err(message_error(desc, "a message without fields has no size"));
        }
        if let Some(choice) = desc.oneofs().iter().find(|oneof| !oneof.is_synthetic()) {
            let why = format!("oneof {} has no layout", choice.name());
            return Err(message_error(desc, &why));
        }
        let unit = is_bit_unit(desc)?;

        self.open.push(index);
        let rules = self.rules;
        let mut built = match rules {
            Rules::Abi(abi) if unit => abi_unit(desc, abi)?,
            Rules::Abi(abi) => self.abi_struct(desc, abi)?,
            Rules::Placed(messages) => {
                let Some(placed) = messages.get(desc.full_name()) else {
                    return Err(message_error(desc, "not in the placement"));
                };
                self.placed_struct(desc, placed, unit)?
            }
        };
        self.open.pop();

        // A message first reached near the root is reused as is further down.
        built.height = 1 + built
            .fields
            .iter()
            .map(|s| height(&s.shape))
            .max()
            .unwrap_or(0);
        if built.height > DEFAULT_MAX_DECODE_DEPTH {
            return Err(too_deep(desc));
        }
        let built = Rc::new(built);
        self.done.insert(index, Rc::clone(&built));
        Ok(built)
    }

    fn abi_struct(
        &mut self,
        desc: &MessageDescriptor,
        abi: &AbiRules,
    ) -> Result<Struct, LayoutError> {
        let too_large = || message_error(desc, "its size in bits does not fit in 64 bits");
        let msg_align = u64::from(message_align(desc)?);
        let (mut end, mut align) = (0u64, msg_align.max(1));
        let mut fields = Vec::with_capacity(desc.fields().len());
        for field in desc.fields() {
            let (want, count) = parts(desc, field)?;
            let pad = field_padding(field)?;
            let (shape, natural_align) = match want {
                Want::Message(index) => {
                    let message = self.message(index)?;
                    let align = if abi.packed { 1 } else { message.align };
                    (Shape::Message(message), align)
                }
                want => {
                    let (leaf, bytes, align) =
                        abi_leaf(&want, abi).map_err(|why| field_error(desc, field, &why))?;
                    let storage = bytes * 8;
                    (
                        Shape::Leaf { leaf, storage },
                        if abi.packed { 1 } else { align },
                    )
                }
            };
            let shape = repeat(shape, count).ok_or_else(too_large)?;
            let field_align = natural_align.max(u64::from(pad.align)).max(1);
            end = end
                .checked_add(u64::from(pad.pad_before))
                .ok_or_else(too_large)?;
            let at = end
                .checked_next_multiple_of(field_align)
                .ok_or_else(too_large)?;
            end = at
                .checked_add(shape.bits() / 8)
                .and_then(|v| v.checked_add(u64::from(pad.pad_after)))
                .ok_or_else(too_large)?;
            align = align.max(field_align);
            fields.push(Slot {
                number: field.number(),
                implicit: field.presence() == FieldPresence::Implicit,
                at: at.checked_mul(8).ok_or_else(too_large)?,
                shape,
            });
        }
        let bytes = end.checked_next_multiple_of(align).ok_or_else(too_large)?;
        bytes.checked_mul(8).ok_or_else(too_large)?;
        Ok(Struct {
            bytes,
            align,
            unit: false,
            height: 0,
            fields,
        })
    }

    fn placed_struct(
        &mut self,
        desc: &MessageDescriptor,
        placed: &PlacedMessage,
        unit: bool,
    ) -> Result<Struct, LayoutError> {
        let Some(bytes) = placed.bytes else {
            return Err(message_error(desc, "the placement states no size"));
        };
        if unit && bytes * 8 != UNIT_BITS {
            return Err(message_error(desc, "a bit-field unit is 4 bytes"));
        }
        if let Some(number) = placed.fields.keys().find(|n| desc.field(**n).is_none()) {
            let why = format!("the placement has field {number}, the message does not");
            return Err(message_error(desc, &why));
        }
        let mut fields = Vec::with_capacity(desc.fields().len());
        for field in desc.fields() {
            let error = |why: &str| field_error(desc, field, why);
            let (want, count) = parts(desc, field)?;
            let &(at, bits) = placed
                .fields
                .get(&field.number())
                .ok_or_else(|| error("not in the placement"))?;
            if at.checked_add(bits).is_none_or(|end| end > bytes * 8) {
                return Err(error("placed past the end of its message"));
            }
            let entries = u64::from(count.unwrap_or(1));
            if bits % entries != 0 {
                return Err(error("its size is not a whole number of bits an entry"));
            }
            let storage = bits / entries;
            let shape = match want {
                Want::Message(index) => {
                    let message = self.message(index)?;
                    if at % 8 != 0 || storage != message.bytes * 8 {
                        return Err(error("placed off a byte, or not with its message's size"));
                    }
                    Shape::Message(message)
                }
                want => {
                    let leaf = placed_leaf(&want, at, storage).map_err(|why| error(&why))?;
                    Shape::Leaf { leaf, storage }
                }
            };
            fields.push(Slot {
                number: field.number(),
                implicit: field.presence() == FieldPresence::Implicit,
                at,
                shape: repeat(shape, count).ok_or_else(|| error("its size overflows"))?,
            });
        }
        fields.sort_by_key(|slot| slot.at);
        if let Some(pair) = fields
            .windows(2)
            .find(|pair| pair[0].at + pair[0].shape.bits() > pair[1].at)
        {
            let why = format!("fields {} and {} overlap", pair[0].number, pair[1].number);
            return Err(message_error(desc, &why));
        }
        Ok(Struct {
            bytes,
            align: 1,
            unit,
            height: 0,
            fields,
        })
    }
}

fn message_error(desc: &MessageDescriptor, why: &str) -> LayoutError {
    LayoutError::Lowering(format!("{}: {why}", desc.full_name()))
}

fn field_error(desc: &MessageDescriptor, field: &FieldDescriptor, why: &str) -> LayoutError {
    LayoutError::Lowering(format!("{}.{}: {why}", desc.full_name(), field.name()))
}

fn too_deep(desc: &MessageDescriptor) -> LayoutError {
    let why = format!("messages nested over {DEFAULT_MAX_DECODE_DEPTH} levels");
    message_error(desc, &why)
}

fn height(shape: &Shape) -> usize {
    match shape {
        Shape::Leaf { .. } => 0,
        Shape::Message(message) => message.height,
        Shape::Array { element, .. } => height(element),
    }
}

/// `shape`, or an array of it, unless the size in bits overflows.
fn repeat(shape: Shape, count: Option<u32>) -> Option<Shape> {
    let Some(count) = count else {
        return Some(shape);
    };
    shape.bits().checked_mul(u64::from(count))?;
    Some(Shape::Array {
        element: Box::new(shape),
        count,
    })
}

/// The bit-fields of a `bit_unit` message, each after the one before.
fn abi_unit(desc: &MessageDescriptor, abi: &AbiRules) -> Result<Struct, LayoutError> {
    for (name, order) in [("byte_order", abi.big), ("bit_field_order", abi.high_first)] {
        order.ok_or_else(|| message_error(desc, &not_stated(name)))?;
    }
    let mut used = 0;
    let mut fields = Vec::with_capacity(desc.fields().len());
    for field in desc.fields() {
        let (
            Want::Int {
                bits,
                signed,
                narrow32,
            },
            None,
        ) = parts(desc, field)?
        else {
            let why = "a bit-field is one integer of stated width";
            return Err(field_error(desc, field, why));
        };
        // Each addend is at most 256 and the sum is checked at every step.
        if used + bits > UNIT_BITS {
            return Err(field_error(desc, field, "past the end of the 32-bit unit"));
        }
        let leaf = Leaf::Int {
            bits,
            signed,
            narrow32,
        };
        fields.push(Slot {
            number: field.number(),
            implicit: field.presence() == FieldPresence::Implicit,
            at: used,
            shape: Shape::Leaf {
                leaf,
                storage: bits,
            },
        });
        used += bits;
    }
    Ok(Struct {
        bytes: UNIT_BITS / 8,
        align: if abi.packed { 1 } else { UNIT_BITS / 8 },
        unit: true,
        height: 0,
        fields,
    })
}

/// What the schema says about `field`, and how many entries it has if it is an array.
fn parts(
    desc: &MessageDescriptor,
    field: &FieldDescriptor,
) -> Result<(Want, Option<u32>), LayoutError> {
    let facts = field_facts(field)
        .map_err(|e| field_error(desc, field, &e.to_string()))?
        .unwrap_or_default();
    let parts = || -> Result<(Want, Option<u32>), String> {
        let (kind, count) = match field.kind() {
            FieldKind::Singular(kind) => {
                if facts.fixed_count.is_some() || facts.counted_by.is_some() {
                    return Err("a count on a field that is not repeated".into());
                }
                (kind, None)
            }
            FieldKind::List(kind) => (kind, Some(entry_count(&facts)?)),
            FieldKind::Map { .. } => return Err("a map has no layout".into()),
        };
        Ok((want(kind, facts.kind.as_ref())?, count))
    };
    parts().map_err(|why| field_error(desc, field, &why))
}

fn entry_count(facts: &Facts) -> Result<u32, String> {
    if facts.counted_by.is_some() {
        return Err("a list counted by a sibling has no fixed layout".into());
    }
    match facts.fixed_count {
        None => Err("a list without fixed_count has no size".into()),
        Some(0) => Err("a list of no entries has no size".into()),
        // Entries are numbered with 32 bits in a path.
        Some(count) => u32::try_from(count).map_err(|_| format!("{count} entries are too many")),
    }
}

fn want(kind: SingularKind, facts: Option<&Kind>) -> Result<Want, String> {
    use ScalarType::{
        Bytes, Fixed32, Fixed64, Int32, Int64, Sfixed32, Sfixed64, Sint32, Sint64, Uint32, Uint64,
    };
    let scalar = match kind {
        SingularKind::Message(index) if facts.is_none() => return Ok(Want::Message(index)),
        SingularKind::Message(_) => {
            return Err("a value held in another encoding has no layout".into());
        }
        SingularKind::Enum(_) => return Err("an enum has no layout".into()),
        SingularKind::Scalar(scalar) => scalar,
    };
    let int_meta = |s: ScalarType| -> Option<(bool, bool)> {
        match s {
            Uint32 | Fixed32 => Some((false, true)),
            Sint32 | Int32 | Sfixed32 => Some((true, true)),
            Uint64 | Fixed64 => Some((false, false)),
            Sint64 | Int64 | Sfixed64 => Some((true, false)),
            _ => None,
        }
    };
    match (scalar, facts) {
        (Bytes, Some(Kind::Int(int))) => {
            if int.c_long {
                return Err("c_long is for an integer scalar without bits".into());
            }
            if (65..=256).contains(&int.bits) {
                Ok(Want::Int {
                    bits: u64::from(int.bits),
                    signed: int.signed,
                    narrow32: false,
                })
            } else {
                Err(format!("an integer of {} bits on a Bytes field", int.bits))
            }
        }
        (s, Some(Kind::Int(int))) if int_meta(s).is_some() => {
            let (is_signed, narrow32) = int_meta(s).unwrap();
            let (bits, signed) = (int.bits, int.signed);
            if signed != is_signed {
                return Err(
                    "a signed integer is a sint32/sint64/int32/int64 and an unsigned one a uint32/uint64"
                        .into(),
                );
            }
            let max_bits = if narrow32 { 32 } else { 64 };
            match (int.c_long, bits) {
                (true, 0) if !narrow32 => Ok(Want::Long {
                    signed,
                    narrow32: false,
                }),
                (true, _) => Err("c_long is for a uint64 or sint64 without bits".into()),
                (false, b) if (1..=max_bits).contains(&b) => Ok(Want::Int {
                    bits: u64::from(b),
                    signed,
                    narrow32,
                }),
                _ => Err(format!("an integer of {bits} bits on a {scalar:?} field")),
            }
        }
        (Fixed64, Some(Kind::Pointer(_))) => Ok(Want::Pointer),
        (s, None) if int_meta(s).is_some() => {
            let (signed, narrow32) = int_meta(s).unwrap();
            Ok(Want::AnyInt { signed, narrow32 })
        }
        (Bytes, None) => Ok(Want::Raw),
        (_, None) => Err(format!("a {scalar:?} field has no layout")),
        (_, Some(_)) => Err(format!("these facts give a {scalar:?} field no layout")),
    }
}

fn not_stated(name: &str) -> String {
    format!("the ABI does not state {name}")
}

/// The leaf, its size in bytes and its alignment in bytes. More than one byte needs a byte order.
fn abi_leaf(want: &Want, abi: &AbiRules) -> Result<(Leaf, u64, u64), String> {
    let stated = |name: &str, value: u32| match value {
        0 => Err(not_stated(name)),
        value => Ok(u64::from(value)),
    };
    let word = |bytes: u64, signed, narrow32| {
        let bits = bytes * 8;
        (
            Leaf::Int {
                bits,
                signed,
                narrow32,
            },
            bytes,
            bytes,
        )
    };
    let (leaf, bytes, align) = match *want {
        Want::Int {
            bits,
            signed,
            narrow32,
        } => {
            let (bytes, align) = match bits {
                0..=8 => (1, 1),
                9..=16 => (2, 2),
                17..=32 => (4, 4),
                33..=64 => (
                    8,
                    if abi.packed {
                        1
                    } else {
                        stated("int64_align", abi.int64_align)?
                    },
                ),
                _ => {
                    if abi.packed && abi.wide_unit == 0 {
                        (bits.div_ceil(8), 1)
                    } else {
                        let unit = stated("wide_unit", abi.wide_unit)?;
                        (
                            bits.div_ceil(8).next_multiple_of(unit),
                            if abi.packed { 1 } else { unit },
                        )
                    }
                }
            };
            (
                Leaf::Int {
                    bits,
                    signed,
                    narrow32,
                },
                bytes,
                align,
            )
        }
        Want::AnyInt { signed, narrow32 } => {
            if narrow32 {
                (
                    Leaf::Int {
                        bits: 32,
                        signed,
                        narrow32: true,
                    },
                    4,
                    4,
                )
            } else {
                let align = if abi.packed {
                    1
                } else {
                    stated("int64_align", abi.int64_align)?
                };
                (
                    Leaf::Int {
                        bits: 64,
                        signed,
                        narrow32: false,
                    },
                    8,
                    align,
                )
            }
        }
        Want::Long { signed, narrow32 } => {
            word(stated("long_bytes", abi.long_bytes)?, signed, narrow32)
        }
        Want::Pointer => word(stated("pointer_bytes", abi.pointer_bytes)?, false, false),
        Want::Raw | Want::Message(_) => {
            return Err("nothing states its width".into());
        }
    };
    if bytes > 1 {
        abi.big.ok_or_else(|| not_stated("byte_order"))?;
    }
    Ok((leaf, bytes, align))
}

fn placed_leaf(want: &Want, at: u64, storage: u64) -> Result<Leaf, String> {
    match *want {
        Want::Int {
            bits,
            signed,
            narrow32,
        } if bits <= storage => Ok(Leaf::Int {
            bits,
            signed,
            narrow32,
        }),
        Want::Int { bits, .. } => Err(format!("{bits} bits placed in {storage}")),
        Want::Long { signed, narrow32 } | Want::AnyInt { signed, narrow32 } => {
            let max = if narrow32 { 32 } else { 64 };
            if storage <= max {
                Ok(Leaf::Int {
                    bits: storage,
                    signed,
                    narrow32,
                })
            } else {
                Err(format!("{storage} bits do not fit a {max}-bit value"))
            }
        }
        Want::Pointer if storage <= 64 => Ok(Leaf::Int {
            bits: storage,
            signed: false,
            narrow32: false,
        }),
        Want::Raw if at.is_multiple_of(8) && storage.is_multiple_of(8) => Ok(Leaf::Raw),
        Want::Raw => Err("bytes placed off a byte".into()),
        _ => Err(format!("{storage} bits do not fit a 64-bit value")),
    }
}
