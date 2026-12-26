// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reading the ArcStar options off linked descriptors.
//!
//! buffa-descriptor keeps custom options as unknown fields of the options message, so they are
//! decoded from there. The descriptor pool is not needed.

use buffa::encoding::{Tag, skip_field};
use buffa::{DecodeError, EnumValue, ExtensionSet, Message, UnknownFieldData};
use buffa_descriptor::{FieldDescriptor, MessageDescriptor};

use crate::proto::facts::Kind;
use crate::proto::{BIT_UNIT, FACTS, Facts};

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

/// The facts declared on `field`, or `None` when the option is absent.
///
/// The generated `FACTS` extension accessor returns `None` for malformed bytes as well, so this
/// decodes the records itself and reports them. A field number or [`BytesKind`] value this version
/// does not know is an error too: passing over it would present the field as a plain one.
///
/// [`BytesKind`]: crate::BytesKind
pub fn field_facts(field: &FieldDescriptor) -> Result<Option<Facts>, StarError> {
    let error = |why: String| StarError {
        option: "protoarc.arcstar.v0.facts",
        on: format!("field {} ({})", field.number(), field.name()),
        why,
    };
    let Some(options) = field.options() else {
        return Ok(None);
    };
    let mut facts: Option<Facts> = None;
    for record in options.unknown_fields().iter() {
        if record.number != FACTS.number() {
            continue;
        }
        let UnknownFieldData::LengthDelimited(bytes) = &record.data else {
            return Err(error("not a length-delimited record".into()));
        };
        // protoc may write one record per option statement; they merge.
        let facts = facts.get_or_insert_default();
        facts
            .merge_from_slice(bytes)
            .map_err(|e| error(e.to_string()))?;
        // One field at a time: a later one can replace the kind an earlier one set, and with it
        // what is not known.
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let field = next_field(&mut rest).map_err(|e| error(e.to_string()))?;
            all_known(&field).map_err(error)?;
        }
    }
    Ok(facts)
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

/// Whether `msg` is declared as bit-fields in one unit, whose size is 32 bits. Any other size that
/// `bit_unit` states is an error, 0 among them.
pub fn is_bit_unit(msg: &MessageDescriptor) -> Result<bool, StarError> {
    let Some(options) = msg.options() else {
        return Ok(false);
    };
    let error = |why: String| StarError {
        option: "protoarc.arcstar.v0.bit_unit",
        on: format!("message {}", msg.full_name()),
        why,
    };
    let mut bit_unit = false;
    for record in options.unknown_fields().iter() {
        if record.number != BIT_UNIT.number() {
            continue;
        }
        match &record.data {
            UnknownFieldData::Varint(UNIT_BITS) => bit_unit = true,
            UnknownFieldData::Varint(bits) => {
                let why = format!("a unit of {bits} bits, and only {UNIT_BITS} is known");
                return Err(error(why));
            }
            _ => return Err(error("not a varint record".into())),
        }
    }
    Ok(bit_unit)
}
