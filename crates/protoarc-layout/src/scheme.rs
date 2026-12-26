// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A checked layout lowering.

use std::collections::{BTreeMap, HashMap};

use buffa::{EnumValue, ExtensionSet};
use protoarc_arcstar::{
    Abi, BitOrder, ByteOrder, How, Lowering, Placement, Refusal, Source, StarError,
};

/// Why a layout could not be computed or bytes could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LayoutError {
    /// The bytes do not fit the layout. `at` is an address in the source.
    #[error(transparent)]
    Refused(Refusal),
    /// The schema and the lowering do not state a layout.
    #[error("no layout: {0}")]
    Lowering(String),
}

impl From<StarError> for LayoutError {
    fn from(error: StarError) -> Self {
        Self::Lowering(error.to_string())
    }
}

/// A [`Lowering`] checked to state a layout.
#[derive(Clone, Debug)]
pub struct LayoutScheme {
    pub(crate) rules: Rules,
}

#[derive(Clone, Debug)]
pub(crate) enum Rules {
    Abi(AbiRules),
    /// By message full name.
    Placed(HashMap<String, PlacedMessage>),
}

/// ABI values. The numbers are 0 (not stated) or a power of two within their limit, and an order is
/// `None` if it is not stated. [`lay_out`](crate::abi::lay_out) refuses a layout that needs a value
/// which is not stated.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AbiRules {
    pub big: Option<bool>,
    pub high_first: Option<bool>,
    pub pointer_bytes: u32,
    pub long_bytes: u32,
    pub int64_align: u32,
    pub wide_unit: u32,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct PlacedMessage {
    pub bytes: Option<u64>,
    /// By field number: bit offset and bit size.
    pub fields: BTreeMap<u32, (u64, u64)>,
}

impl LayoutScheme {
    /// Checks what can be checked without a schema.
    ///
    /// An ABI number of 0 and an unspecified order mean "not stated", which is an error once a
    /// field needs the value. The lowering's `schema` digest is not compared with anything here.
    pub fn new(lowering: Lowering) -> Result<Self, LayoutError> {
        Self::checked(&lowering).map_err(LayoutError::Lowering)
    }

    fn checked(lowering: &Lowering) -> Result<Self, String> {
        all_known("Lowering", lowering)?;
        let layout = match &lowering.how {
            Some(How::Layout(layout)) => layout,
            Some(How::Der(_)) => return Err("the lowering is DER, not a layout".into()),
            None => return Err("the lowering states no encoding".into()),
        };
        all_known("Layout", &**layout)?;
        let rules = match &layout.source {
            Some(Source::Abi(abi)) => Rules::Abi(abi_rules(abi)?),
            Some(Source::Placed(placement)) => Rules::Placed(placed_messages(placement)?),
            None => return Err("the layout names neither an ABI nor a placement".into()),
        };
        Ok(Self { rules })
    }
}

fn all_known(name: &str, message: &impl ExtensionSet) -> Result<(), String> {
    match message.unknown_fields().iter().next() {
        Some(field) => Err(format!("unknown field {} in {name}", field.number)),
        None => Ok(()),
    }
}

fn abi_rules(abi: &Abi) -> Result<AbiRules, String> {
    all_known("Abi", abi)?;
    // A 64-bit integer is 8 bytes, so a larger alignment would leave holes between array entries.
    for (name, value, max) in [
        ("pointer_bytes", abi.pointer_bytes, 8),
        ("long_bytes", abi.long_bytes, 8),
        ("int64_align", abi.int64_align, 8),
        ("wide_unit", abi.wide_unit, u32::MAX),
    ] {
        if value != 0 && (!value.is_power_of_two() || value > max) {
            return Err(format!("{name} is {value}, not a power of two up to {max}"));
        }
    }
    Ok(AbiRules {
        big: match abi.byte_order {
            EnumValue::Known(ByteOrder::BYTE_ORDER_UNSPECIFIED) => None,
            EnumValue::Known(ByteOrder::LITTLE) => Some(false),
            EnumValue::Known(ByteOrder::BIG) => Some(true),
            EnumValue::Unknown(value) => return Err(format!("unknown ByteOrder value {value}")),
        },
        high_first: match abi.bit_field_order {
            EnumValue::Known(BitOrder::BIT_ORDER_UNSPECIFIED) => None,
            EnumValue::Known(BitOrder::LOW_FIRST) => Some(false),
            EnumValue::Known(BitOrder::HIGH_FIRST) => Some(true),
            EnumValue::Unknown(value) => return Err(format!("unknown BitOrder value {value}")),
        },
        pointer_bytes: abi.pointer_bytes,
        long_bytes: abi.long_bytes,
        int64_align: abi.int64_align,
        wide_unit: abi.wide_unit,
    })
}

fn placed_messages(placement: &Placement) -> Result<HashMap<String, PlacedMessage>, String> {
    all_known("Placement", placement)?;
    let mut messages: HashMap<String, PlacedMessage> = HashMap::new();
    for sized in &placement.messages {
        all_known("Sized", sized)?;
        // Offsets are in bits, so the size in bits has to fit too.
        if sized.bytes == 0 || sized.bytes.checked_mul(8).is_none() {
            return Err(format!("{} is {} bytes", sized.message, sized.bytes));
        }
        let message = messages.entry(sized.message.clone()).or_default();
        if message.bytes.replace(sized.bytes).is_some() {
            return Err(format!("{} is sized twice", sized.message));
        }
    }
    for placed in &placement.fields {
        all_known("Placed", placed)?;
        let place = format!("{} field {}", placed.message, placed.number);
        if placed.bit_size == 0 {
            return Err(format!("{place} is placed with no size"));
        }
        let message = messages.entry(placed.message.clone()).or_default();
        let bits = (placed.bit_offset, placed.bit_size);
        if message.fields.insert(placed.number, bits).is_some() {
            return Err(format!("{place} is placed twice"));
        }
    }
    Ok(messages)
}
