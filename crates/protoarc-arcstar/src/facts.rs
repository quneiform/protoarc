// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reading the ArcStar options (`protoarc.arcstar.v0.*` and short `arc.*` shorthands) off
//! linked descriptors.
//!
//! buffa-descriptor keeps custom options as unknown fields of the options message, so they are
//! decoded from there. The descriptor pool is not needed.

use buffa::encoding::{Tag, skip_field};
use buffa::{DecodeError, EnumValue, ExtensionSet, Message, UnknownFieldData};
use buffa_descriptor::{FieldDescriptor, FieldKind, MessageDescriptor, ScalarType, SingularKind};

use crate::proto::arc;
use crate::proto::facts::Kind;
use crate::proto::{
    BIT_UNIT, BytesKind, DISPLAY, Display, FACTS, Facts, Holds, Int, PROTOCOL, Pointer, Protocol,
};

/// Explicit padding and alignment hints declared on a field via `arc.pad_before`,
/// `arc.pad_after`, and `arc.align`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FieldPadding {
    /// Bytes to skip immediately before this field.
    pub pad_before: u32,
    /// Bytes to skip immediately after this field.
    pub pad_after: u32,
    /// Explicit minimum alignment in bytes (0 means natural ABI alignment).
    pub align: u32,
}

/// An ArcStar option is present but cannot be decoded, or states a fact this version does not
/// know.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("bad option {option} on {on}: {why}")]
pub struct StarError {
    /// Full name of the option.
    pub option: &'static str,
    /// The field or message that carries it.
    pub on: String,
    pub why: String,
}

fn field_is_signed_scalar(field: &FieldDescriptor) -> bool {
    let singular = match field.kind() {
        FieldKind::Singular(k) | FieldKind::List(k) => k,
        FieldKind::Map { .. } => return false,
    };
    matches!(
        singular,
        SingularKind::Scalar(
            ScalarType::Sint32
                | ScalarType::Sint64
                | ScalarType::Int32
                | ScalarType::Int64
                | ScalarType::Sfixed32
                | ScalarType::Sfixed64
        )
    )
}

/// The facts declared on `field` (via either `protoarc.arcstar.v0.facts` or the short `arc.*`
/// field options), or `None` when no ArcStar fact option is present.
pub fn field_facts(field: &FieldDescriptor) -> Result<Option<Facts>, StarError> {
    let error = |option: &'static str, why: String| StarError {
        option,
        on: format!("field {} ({})", field.number(), field.name()),
        why,
    };
    let Some(options) = field.options() else {
        return Ok(None);
    };
    let mut facts: Option<Facts> = None;
    let set_kind =
        |facts: &mut Option<Facts>, option: &'static str, kind: Kind| -> Result<(), StarError> {
            let f = facts.get_or_insert_default();
            if f.kind.is_some() {
                return Err(error(
                    option,
                    "conflicts with another fact kind on this field".into(),
                ));
            }
            f.kind = Some(kind);
            Ok(())
        };

    for record in options.unknown_fields().iter() {
        let num = record.number;
        if num == FACTS.number() {
            let UnknownFieldData::LengthDelimited(bytes) = &record.data else {
                return Err(error(
                    "protoarc.arcstar.v0.facts",
                    "not a length-delimited record".into(),
                ));
            };
            let f = facts.get_or_insert_default();
            f.merge_from_slice(bytes)
                .map_err(|e| error("protoarc.arcstar.v0.facts", e.to_string()))?;
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                let single = next_field(&mut rest)
                    .map_err(|e| error("protoarc.arcstar.v0.facts", e.to_string()))?;
                all_known(&single).map_err(|why| error("protoarc.arcstar.v0.facts", why))?;
            }
        } else if num == arc::BITS.number() {
            let UnknownFieldData::Varint(bits) = record.data else {
                return Err(error("arc.bits", "not a varint record".into()));
            };
            let bits = u32::try_from(bits)
                .map_err(|_| error("arc.bits", format!("{bits} does not fit in u32")))?;
            let signed = field_is_signed_scalar(field);
            set_kind(
                &mut facts,
                "arc.bits",
                Kind::Int(Box::new(Int {
                    bits,
                    signed,
                    c_long: false,
                    ..Default::default()
                })),
            )?;
        } else if num == arc::SBITS.number() {
            let UnknownFieldData::Varint(bits) = record.data else {
                return Err(error("arc.sbits", "not a varint record".into()));
            };
            let bits = u32::try_from(bits)
                .map_err(|_| error("arc.sbits", format!("{bits} does not fit in u32")))?;
            set_kind(
                &mut facts,
                "arc.sbits",
                Kind::Int(Box::new(Int {
                    bits,
                    signed: true,
                    c_long: false,
                    ..Default::default()
                })),
            )?;
        } else if num == arc::C_LONG.number() {
            let UnknownFieldData::Varint(flag) = record.data else {
                return Err(error("arc.c_long", "not a varint record".into()));
            };
            if flag != 0 {
                let signed = field_is_signed_scalar(field);
                set_kind(
                    &mut facts,
                    "arc.c_long",
                    Kind::Int(Box::new(Int {
                        bits: 0,
                        signed,
                        c_long: true,
                        ..Default::default()
                    })),
                )?;
            }
        } else if num == arc::COUNT.number() {
            let UnknownFieldData::Varint(count) = record.data else {
                return Err(error("arc.count", "not a varint record".into()));
            };
            let f = facts.get_or_insert_default();
            f.fixed_count = Some(count);
        } else if num == arc::COUNTED_BY.number() {
            let UnknownFieldData::Varint(sibling) = record.data else {
                return Err(error("arc.counted_by", "not a varint record".into()));
            };
            let sibling = u32::try_from(sibling)
                .map_err(|_| error("arc.counted_by", format!("{sibling} does not fit in u32")))?;
            let f = facts.get_or_insert_default();
            f.counted_by = Some(sibling);
        } else if num == arc::PTR.number() {
            let UnknownFieldData::LengthDelimited(bytes) = &record.data else {
                return Err(error("arc.ptr", "not a length-delimited record".into()));
            };
            let ptr =
                Pointer::decode_from_slice(bytes).map_err(|e| error("arc.ptr", e.to_string()))?;
            no_unknown_fields("Pointer", &ptr).map_err(|why| error("arc.ptr", why))?;
            set_kind(&mut facts, "arc.ptr", Kind::Pointer(Box::new(ptr)))?;
        } else if num == arc::HOLDS.number() {
            let UnknownFieldData::LengthDelimited(bytes) = &record.data else {
                return Err(error("arc.holds", "not a length-delimited record".into()));
            };
            let holds =
                Holds::decode_from_slice(bytes).map_err(|e| error("arc.holds", e.to_string()))?;
            no_unknown_fields("Holds", &holds).map_err(|why| error("arc.holds", why))?;
            for case in &holds.cases {
                no_unknown_fields("Case", case).map_err(|why| error("arc.holds", why))?;
            }
            set_kind(&mut facts, "arc.holds", Kind::Holds(Box::new(holds)))?;
        } else if num == arc::KIND.number() {
            let UnknownFieldData::Varint(raw) = record.data else {
                return Err(error("arc.kind", "not a varint record".into()));
            };
            let val = i32::try_from(raw)
                .map_err(|_| error("arc.kind", format!("{raw} does not fit in enum i32")))?;
            let kind = EnumValue::<BytesKind>::from(val);
            if let EnumValue::Unknown(v) = kind {
                return Err(error("arc.kind", format!("unknown BytesKind value {v}")));
            }
            set_kind(&mut facts, "arc.kind", Kind::BytesKind(kind))?;
        }
    }
    Ok(facts)
}

/// Explicit padding and alignment hints declared on `field` via `arc.pad_before`,
/// `arc.pad_after`, and `arc.align`.
pub fn field_padding(field: &FieldDescriptor) -> Result<FieldPadding, StarError> {
    let error = |option: &'static str, why: String| StarError {
        option,
        on: format!("field {} ({})", field.number(), field.name()),
        why,
    };
    let Some(options) = field.options() else {
        return Ok(FieldPadding::default());
    };
    let mut pad = FieldPadding::default();
    for record in options.unknown_fields().iter() {
        let num = record.number;
        if num == arc::PAD_BEFORE.number() {
            let UnknownFieldData::Varint(v) = record.data else {
                return Err(error("arc.pad_before", "not a varint record".into()));
            };
            pad.pad_before = u32::try_from(v)
                .map_err(|_| error("arc.pad_before", format!("{v} does not fit in u32")))?;
        } else if num == arc::PAD_AFTER.number() {
            let UnknownFieldData::Varint(v) = record.data else {
                return Err(error("arc.pad_after", "not a varint record".into()));
            };
            pad.pad_after = u32::try_from(v)
                .map_err(|_| error("arc.pad_after", format!("{v} does not fit in u32")))?;
        } else if num == arc::ALIGN.number() {
            let UnknownFieldData::Varint(v) = record.data else {
                return Err(error("arc.align", "not a varint record".into()));
            };
            let align = u32::try_from(v)
                .map_err(|_| error("arc.align", format!("{v} does not fit in u32")))?;
            if align != 0 && !align.is_power_of_two() {
                return Err(error("arc.align", format!("{align} is not a power of two")));
            }
            pad.align = align;
        }
    }
    Ok(pad)
}

/// Explicit minimum message alignment declared via `option (arc.msg_align) = N`, or 0 when absent.
pub fn message_align(msg: &MessageDescriptor) -> Result<u32, StarError> {
    let error = |why: String| StarError {
        option: "arc.msg_align",
        on: format!("message {}", msg.full_name()),
        why,
    };
    let Some(options) = msg.options() else {
        return Ok(0);
    };
    let mut align = 0u32;
    for record in options.unknown_fields().iter() {
        if record.number != arc::MSG_ALIGN.number() {
            continue;
        }
        let UnknownFieldData::Varint(v) = record.data else {
            return Err(error("not a varint record".into()));
        };
        let a = u32::try_from(v).map_err(|_| error(format!("{v} does not fit in u32")))?;
        if a != 0 && !a.is_power_of_two() {
            return Err(error(format!("{a} is not a power of two")));
        }
        align = a;
    }
    Ok(align)
}

/// Splits the first field off the encoded facts in `bytes`, and gives it as facts of its own.
fn next_field(bytes: &mut &[u8]) -> Result<Facts, DecodeError> {
    let start = *bytes;
    let tag = Tag::decode(bytes)?;
    skip_field(tag, bytes)?;
    Facts::decode_from_slice(&start[..start.len() - bytes.len()])
}

/// Refuses facts holding anything the generated types have no place for.
fn all_known(facts: &Facts) -> Result<(), String> {
    no_unknown_fields("Facts", facts)?;
    match &facts.kind {
        None | Some(Kind::BytesKind(EnumValue::Known(_))) => Ok(()),
        Some(Kind::BytesKind(EnumValue::Unknown(value))) => {
            Err(format!("unknown BytesKind value {value}"))
        }
        Some(Kind::Int(int)) => no_unknown_fields("Int", &**int),
        Some(Kind::Pointer(pointer)) => no_unknown_fields("Pointer", &**pointer),
        Some(Kind::Holds(holds)) => {
            no_unknown_fields("Holds", &**holds)?;
            holds
                .cases
                .iter()
                .try_for_each(|case| no_unknown_fields("Case", case))
        }
    }
}

fn no_unknown_fields(name: &str, message: &impl ExtensionSet) -> Result<(), String> {
    match message.unknown_fields().iter().next() {
        Some(field) => Err(format!("unknown field {} in {name}", field.number)),
        None => Ok(()),
    }
}

/// The one size of a unit of bit-fields known so far, in bits.
const UNIT_BITS: u64 = 32;

/// Whether `msg` is declared as bit-fields in one unit (via either `protoarc.arcstar.v0.bit_unit`
/// or `arc.unit`), whose size is 32 bits. Any other size is an error, 0 among them.
pub fn is_bit_unit(msg: &MessageDescriptor) -> Result<bool, StarError> {
    let Some(options) = msg.options() else {
        return Ok(false);
    };
    let error = |option: &'static str, why: String| StarError {
        option,
        on: format!("message {}", msg.full_name()),
        why,
    };
    let mut bit_unit = false;
    for record in options.unknown_fields().iter() {
        let option = if record.number == BIT_UNIT.number() {
            "protoarc.arcstar.v0.bit_unit"
        } else if record.number == arc::UNIT.number() {
            "arc.unit"
        } else {
            continue;
        };
        match &record.data {
            UnknownFieldData::Varint(UNIT_BITS) => bit_unit = true,
            UnknownFieldData::Varint(bits) => {
                let why = format!("a unit of {bits} bits, and only {UNIT_BITS} is known");
                return Err(error(option, why));
            }
            _ => return Err(error(option, "not a varint record".into())),
        }
    }
    Ok(bit_unit)
}

/// The Wireshark-style display annotations declared on `field` (via either
/// `protoarc.arcstar.v0.display` or `arc.ws`), or `None` when absent.
pub fn field_display(field: &FieldDescriptor) -> Result<Option<Display>, StarError> {
    let error = |option: &'static str, why: String| StarError {
        option,
        on: format!("field {} ({})", field.number(), field.name()),
        why,
    };
    let Some(options) = field.options() else {
        return Ok(None);
    };
    let mut display: Option<Display> = None;
    for record in options.unknown_fields().iter() {
        let option = if record.number == DISPLAY.number() {
            "protoarc.arcstar.v0.display"
        } else if record.number == arc::WS.number() {
            "arc.ws"
        } else {
            continue;
        };
        let UnknownFieldData::LengthDelimited(bytes) = &record.data else {
            return Err(error(option, "not a length-delimited record".into()));
        };
        let d = display.get_or_insert_default();
        d.merge_from_slice(bytes)
            .map_err(|e| error(option, e.to_string()))?;
        no_unknown_fields("Display", d).map_err(|why| error(option, why))?;
        if let EnumValue::Unknown(v) = d.base {
            return Err(error(option, format!("unknown DisplayBase value {v}")));
        }
        for flag in &d.flags {
            no_unknown_fields("FlagBit", flag).map_err(|why| error(option, why))?;
        }
    }
    Ok(display)
}

/// The Wireshark-style protocol metadata declared on `msg` (via either
/// `protoarc.arcstar.v0.protocol` or `arc.proto`), or `None` when absent.
pub fn message_protocol(msg: &MessageDescriptor) -> Result<Option<Protocol>, StarError> {
    let error = |option: &'static str, why: String| StarError {
        option,
        on: format!("message {}", msg.full_name()),
        why,
    };
    let Some(options) = msg.options() else {
        return Ok(None);
    };
    let mut protocol: Option<Protocol> = None;
    for record in options.unknown_fields().iter() {
        let option = if record.number == PROTOCOL.number() {
            "protoarc.arcstar.v0.protocol"
        } else if record.number == arc::PROTO.number() {
            "arc.proto"
        } else {
            continue;
        };
        let UnknownFieldData::LengthDelimited(bytes) = &record.data else {
            return Err(error(option, "not a length-delimited record".into()));
        };
        let p = protocol.get_or_insert_default();
        p.merge_from_slice(bytes)
            .map_err(|e| error(option, e.to_string()))?;
        no_unknown_fields("Protocol", p).map_err(|why| error(option, why))?;
        if let Some(hl) = p.header_length.as_option() {
            no_unknown_fields("HeaderLength", hl).map_err(|why| error(option, why))?;
        }
        if let Some(next) = p.next.as_option() {
            no_unknown_fields("NextProtocol", next).map_err(|why| error(option, why))?;
            for case in &next.cases {
                no_unknown_fields("NextCase", case).map_err(|why| error(option, why))?;
            }
        }
    }
    Ok(protocol)
}
