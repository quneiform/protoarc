// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The content octets of primitive values: DER's rule for each type.

use std::borrow::Cow;

use protoarc_tree::{FieldValue, Scalar};

use crate::schema::Leaf;

/// The octet at which octets are refused, and why.
pub(crate) type Wrong = (usize, String);

/// The value of `octets`, the whole content of a value of type `leaf`.
pub(crate) fn decode(leaf: Leaf, octets: &[u8]) -> Result<FieldValue, Wrong> {
    match leaf {
        Leaf::Boolean => {
            return match octets {
                [0xff] => Ok(FieldValue::Scalar(Scalar::Bool(true))),
                [0] => Ok(FieldValue::Scalar(Scalar::Bool(false))),
                _ => Err((0, "a BOOLEAN is one octet, 0xFF or 0x00".into())),
            };
        }
        Leaf::Integer {
            bits,
            signed,
            narrow32,
        } => {
            minimal_integer(octets)?;
            fits(octets, bits, signed)?;
            // The sign, then every octet. One that is all sign may shift out.
            let start = if negative(octets) { u64::MAX } else { 0 };
            let value = octets
                .iter()
                .fold(start, |value, octet| value << 8 | u64::from(*octet));
            return Ok(FieldValue::Scalar(match (signed, narrow32) {
                (true, true) => Scalar::Int32(value.cast_signed() as i32),
                (false, true) => Scalar::Uint32(value as u32),
                (true, false) => Scalar::Int64(value.cast_signed()),
                (false, false) => Scalar::Uint64(value),
            }));
        }
        Leaf::WideInteger(width) => {
            minimal_integer(octets)?;
            if let Some((bits, signed)) = width {
                fits(octets, bits, signed)?;
                return Ok(FieldValue::from_bytes(widen(octets, bits).into()));
            }
        }
        Leaf::Utf8String => return text(octets, "UTF8String", |_| true),
        Leaf::NumericString => {
            return text(octets, "NumericString", |c| c.is_ascii_digit() || c == b' ');
        }
        Leaf::PrintableString => {
            return text(octets, "PrintableString", |c| {
                c.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&c)
            });
        }
        Leaf::Ia5String => return text(octets, "IA5String", |c| c.is_ascii()),
        Leaf::VisibleString => {
            return text(octets, "VisibleString", |c| (b' '..=b'~').contains(&c));
        }
        Leaf::UniversalString => characters(octets, 4)?,
        Leaf::BmpString => characters(octets, 2)?,
        Leaf::OctetString | Leaf::TeletexString => {}
        Leaf::ObjectId => object_id(octets)?,
        Leaf::BitString => bit_string(octets)?,
        Leaf::UtcTime => time(octets, 6, false)?,
        Leaf::GeneralizedTime => time(octets, 8, true)?,
    }
    Ok(FieldValue::bytes(octets))
}

/// The text of `octets`, if `allowed` takes each of them and they are UTF-8. For a type without
/// characters above ASCII `allowed` refuses those octets.
fn text(octets: &[u8], name: &str, allowed: fn(u8) -> bool) -> Result<FieldValue, Wrong> {
    let wrong = |at| (at, format!("octet {:#04x} is not of a {name}", octets[at]));
    if let Some(at) = octets.iter().position(|octet| !allowed(*octet)) {
        return Err(wrong(at));
    }
    // At the first octet of what is not a character.
    let text = str::from_utf8(octets).map_err(|e| wrong(e.valid_up_to()))?;
    Ok(FieldValue::string(text))
}

/// Checks that `octets` are characters of `size` octets each.
fn characters(octets: &[u8], size: usize) -> Result<(), Wrong> {
    let len = octets.len();
    match len % size {
        0 => Ok(()),
        _ => Err((
            len,
            format!("{len} octets where there are {size} octets a character"),
        )),
    }
}

/// The content of `value`, for a value of type `leaf`, or `None` if a value of that type is never of
/// this kind. It is DER if [`decode`] accepts it, and then `decode` gives `value`.
pub(crate) fn encode(leaf: Leaf, value: &FieldValue) -> Option<Result<Cow<'_, [u8]>, String>> {
    Some(Ok(match (leaf, value) {
        (Leaf::Boolean, FieldValue::Scalar(Scalar::Bool(value))) => {
            vec![if *value { 0xff } else { 0 }].into()
        }
        (
            Leaf::Integer {
                signed: true,
                narrow32: true,
                ..
            },
            FieldValue::Scalar(Scalar::Int32(value)),
        ) => minimal(&i128::from(*value).to_be_bytes()).to_vec().into(),
        (
            Leaf::Integer {
                signed: false,
                narrow32: true,
                ..
            },
            FieldValue::Scalar(Scalar::Uint32(value)),
        ) => minimal(&i128::from(*value).to_be_bytes()).to_vec().into(),
        (
            Leaf::Integer {
                signed: true,
                narrow32: false,
                ..
            },
            FieldValue::Scalar(Scalar::Int64(value)),
        ) => minimal(&i128::from(*value).to_be_bytes()).to_vec().into(),
        (
            Leaf::Integer {
                signed: false,
                narrow32: false,
                ..
            },
            FieldValue::Scalar(Scalar::Uint64(value)),
        ) => minimal(&i128::from(*value).to_be_bytes()).to_vec().into(),
        (Leaf::Boolean | Leaf::Integer { .. }, _) => return None,
        (Leaf::WideInteger(Some((bits, signed))), FieldValue::Bytes(octets)) => {
            return Some(narrow(octets, bits, signed));
        }
        (leaf, FieldValue::String(text)) if leaf.is_text() => text.as_bytes().into(),
        (leaf, FieldValue::Bytes(octets)) if !leaf.is_text() => octets[..].into(),
        _ => return None,
    }))
}

/// How many octets the tree has for an integer of `bits` bits, more than 64.
fn width(bits: u32) -> usize {
    bits.div_ceil(8) as usize
}

/// The tree's octets for the integer whose content `octets` are. They are minimal and fit `bits`.
fn widen(octets: &[u8], bits: u32) -> Vec<u8> {
    let width = width(bits);
    // One octet more than the width is the zero before an unsigned integer with its top bit set.
    let octets = &octets[octets.len().saturating_sub(width)..];
    let fill = if octets.len() < width && negative(octets) {
        0xff
    } else {
        0
    };
    let mut wide = vec![fill; width];
    wide[width - octets.len()..].copy_from_slice(octets);
    wide
}

/// The content for the tree's `octets` of an integer of `bits` bits: the inverse of [`widen`]. It does
/// not fit `bits` if the bits above them are not what the sign calls for.
fn narrow(octets: &[u8], bits: u32, signed: bool) -> Result<Cow<'_, [u8]>, String> {
    let (len, width) = (octets.len(), width(bits));
    if len != width {
        return Err(format!(
            "{len} octets where an integer of {bits} bits has {width}"
        ));
    }
    Ok(match !signed && negative(octets) {
        true => [&[0], octets].concat().into(),
        false => minimal(octets).into(),
    })
}

/// The least octets of a number in two's complement.
fn minimal(octets: &[u8]) -> &[u8] {
    let sign = if negative(octets) { 0xff } else { 0 };
    // An octet that is all sign goes if the next one has the same sign.
    let extra = octets
        .windows(2)
        .take_while(|pair| pair[0] == sign && (pair[1] ^ sign) & 0x80 == 0)
        .count();
    &octets[extra..]
}

fn negative(octets: &[u8]) -> bool {
    octets.first().is_some_and(|first| first & 0x80 != 0)
}

fn minimal_integer(octets: &[u8]) -> Result<(), Wrong> {
    match octets {
        [] => Err((0, "an INTEGER without content".into())),
        [0, next, ..] if next & 0x80 == 0 => Err((0, "an INTEGER with a leading zero".into())),
        [0xff, next, ..] if next & 0x80 != 0 => {
            Err((0, "an INTEGER with a leading sign octet".into()))
        }
        _ => Ok(()),
    }
}

/// `octets` are minimal, so not empty.
fn fits(octets: &[u8], bits: u32, signed: bool) -> Result<(), Wrong> {
    let first = octets[0];
    let above = match negative(octets) {
        true if !signed => return Err((0, "a negative INTEGER in an unsigned field".into())),
        true => first.leading_ones(),
        false => first.leading_zeros(),
    };
    // A signed integer needs one bit for its sign.
    let used = octets.len() as u64 * 8 - u64::from(above) + u64::from(signed);
    match used <= u64::from(bits) {
        true => Ok(()),
        false => Err((
            0,
            format!("an INTEGER of {used} bits where {bits} are stated"),
        )),
    }
}

fn object_id(octets: &[u8]) -> Result<(), Wrong> {
    if octets.is_empty() {
        return Err((0, "an OBJECT IDENTIFIER without content".into()));
    }
    let mut start = 0;
    for (i, octet) in octets.iter().enumerate() {
        if i == start && *octet == 0x80 {
            return Err((i, "an OBJECT IDENTIFIER arc with a leading zero".into()));
        }
        if octet & 0x80 == 0 {
            start = i + 1;
        }
    }
    match start == octets.len() {
        true => Ok(()),
        false => Err((
            octets.len() - 1,
            "an OBJECT IDENTIFIER arc without an end".into(),
        )),
    }
}

fn bit_string(octets: &[u8]) -> Result<(), Wrong> {
    let Some((&unused, bits)) = octets.split_first() else {
        return Err((0, "a BIT STRING without its count of unused bits".into()));
    };
    if unused > 7 || (unused > 0 && bits.is_empty()) {
        let len = bits.len();
        return Err((0, format!("{unused} unused bits in {len} octets")));
    }
    match bits.last() {
        Some(last) if last & ((1 << unused) - 1) != 0 => {
            Err((bits.len(), "an unused bit is set".into()))
        }
        _ => Ok(()),
    }
}

/// A date of `date` digits, six digits of time, a fraction if allowed, and `Z`.
fn time(octets: &[u8], date: usize, fraction: bool) -> Result<(), Wrong> {
    let digits = date + 6;
    let count = |octets: &[u8]| octets.iter().take_while(|c| c.is_ascii_digit()).count();
    let found = count(octets);
    if found < digits {
        return Err((found, format!("a time with fewer than {digits} digits")));
    }
    if octets[date..].starts_with(b"24") {
        return Err((date, "midnight is hour 00".into()));
    }
    let mut end = digits;
    if fraction && octets.get(end) == Some(&b'.') {
        let places = count(&octets[end + 1..]);
        end += 1 + places;
        if places == 0 {
            return Err((end, "a fraction without digits".into()));
        }
        if octets[end - 1] == b'0' {
            return Err((end - 1, "a fraction with a trailing zero".into()));
        }
    }
    match &octets[end..] {
        [b'Z'] => Ok(()),
        [b'Z', ..] => Err((end + 1, "octets after the Z of a time".into())),
        _ => Err((end, "a time without Z after its digits".into())),
    }
}
