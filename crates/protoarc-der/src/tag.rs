// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Identifier and length octets. `der` reads and writes the lengths. Its tags are not used: it knows
//! only some of the universal types, and refuses the others.

use std::fmt;
use std::ops::Range;

use der::{Decode, Encode, ErrorKind, Length, Reader, SliceReader};

use crate::content::Wrong;

/// `(context-specific, number)`: a universal tag unless the first is true.
pub(crate) type TagId = (bool, u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Universal,
    Application,
    ContextSpecific,
    Private,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Tag {
    class: Class,
    pub constructed: bool,
    number: u32,
}

/// A tag, and where the content is in the octets it was read from.
pub(crate) struct Head {
    pub tag: Tag,
    pub content: Range<usize>,
}

impl Head {
    /// The tag and length at the start of `octets`, which hold all of the content. If there are
    /// none, the position is the first octet that is wrong or missing.
    pub fn read(octets: &[u8]) -> Result<Self, Wrong> {
        let end = octets.len();
        let (tag, read) = Tag::read(octets).map_err(|e| match e {
            TagError::Incomplete => (end, "the octets end inside a tag".into()),
            TagError::Wrong(read, why) => (read, why.into()),
        })?;
        let length = |octets| {
            let mut reader = SliceReader::new(octets)?;
            let len = usize::try_from(Length::decode(&mut reader)?)?;
            Ok((len, usize::try_from(reader.position())?))
        };
        let (len, start) = length(&octets[read..]).map_err(|e: der::Error| {
            let at = match (e.kind(), e.position()) {
                (ErrorKind::Incomplete { .. }, _) => end,
                (_, Some(position)) => read + u32::from(position) as usize,
                (_, None) => read,
            };
            (at, format!("not a DER length: {}", e.kind()))
        })?;
        let start = read + start;
        let there = end - start;
        if len > there {
            return Err((end, format!("{there} octets where {len} are stated")));
        }
        Ok(Self {
            tag,
            content: start..start + len,
        })
    }

    /// The tag `id` and the length of a content of `len` octets.
    pub fn octets(id: TagId, constructed: bool, len: usize) -> Result<Vec<u8>, String> {
        // `read` counts what follows a tag in 32 bits, so the length octets have to fit too.
        let too_long = |_| format!("a value of {len} octets, over 4 GiB");
        let length = Length::try_from(len).map_err(too_long)?;
        (length.encoded_len() + length).map_err(too_long)?;
        let mut out = Vec::new();
        Tag::new(id, constructed).write(&mut out);
        length.encode_to_vec(&mut out).map_err(too_long)?;
        Ok(out)
    }
}

/// Why octets do not start with a tag, and how many of them were read.
enum TagError {
    /// The octets end before the tag does.
    Incomplete,
    Wrong(usize, &'static str),
}

impl Tag {
    fn new((context_specific, number): TagId, constructed: bool) -> Self {
        Self {
            class: match context_specific {
                true => Class::ContextSpecific,
                false => Class::Universal,
            },
            constructed,
            number,
        }
    }

    fn write(self, out: &mut Vec<u8>) {
        let class = match self.class {
            Class::Universal => 0,
            Class::Application => 1,
            Class::ContextSpecific => 2,
            Class::Private => 3,
        };
        let first = class << 6 | u8::from(self.constructed) << 5;
        if self.number < 0x1f {
            out.push(first | self.number as u8);
            return;
        }
        out.push(first | 0x1f);
        let groups = (u32::BITS - self.number.leading_zeros()).div_ceil(7);
        for group in (0..groups).rev() {
            let more = if group > 0 { 0x80 } else { 0 };
            out.push(more | (self.number >> (7 * group)) as u8 & 0x7f);
        }
    }

    /// The tag at the start of `octets`, and how many it takes.
    fn read(octets: &[u8]) -> Result<(Self, usize), TagError> {
        let (&first, rest) = octets.split_first().ok_or(TagError::Incomplete)?;
        let tag = |number| Self {
            class: match first >> 6 {
                0 => Class::Universal,
                1 => Class::Application,
                2 => Class::ContextSpecific,
                _ => Class::Private,
            },
            constructed: first & 0x20 != 0,
            number,
        };
        if first & 0x1f != 0x1f {
            return Ok((tag(u32::from(first & 0x1f)), 1));
        }
        let mut number = 0u32;
        for (i, octet) in rest.iter().enumerate() {
            let read = i + 2;
            if i == 0 && *octet == 0x80 {
                return Err(TagError::Wrong(read, "a tag number with a leading zero"));
            }
            number = number
                .checked_mul(0x80)
                .ok_or(TagError::Wrong(read, "a tag number over 32 bits"))?
                | u32::from(octet & 0x7f);
            if octet & 0x80 == 0 {
                return match number {
                    0..=30 => Err(TagError::Wrong(read, "a tag number under 31 in long form")),
                    _ => Ok((tag(number), read)),
                };
            }
        }
        Err(TagError::Incomplete)
    }

    /// `None` for the classes a lowering cannot state.
    pub fn id(self) -> Option<TagId> {
        match self.class {
            Class::Universal => Some((false, self.number)),
            Class::ContextSpecific => Some((true, self.number)),
            Class::Application | Class::Private => None,
        }
    }

    /// Why no DER value starts with this tag, if none does. The universal types are those of
    /// X.680; a tag of another class can be on any type, so nothing is known about its form.
    pub fn not_der(self) -> Option<&'static str> {
        if self.class != Class::Universal {
            return None;
        }
        let constructed = match self.number {
            // EXTERNAL, EMBEDDED PDV, SEQUENCE, SET, CHARACTER STRING
            8 | 11 | 16 | 17 | 29 => true,
            0 | 15 | 37.. => return Some("the number of no universal type"),
            // DER has the string types primitive too.
            _ => false,
        };
        match (constructed, self.constructed) {
            (true, false) => Some("a primitive encoding of a constructed type"),
            (false, true) => Some("a constructed encoding of a primitive type"),
            _ => None,
        }
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let class = match self.class {
            Class::Universal => "UNIVERSAL ",
            Class::Application => "APPLICATION ",
            Class::ContextSpecific => "",
            Class::Private => "PRIVATE ",
        };
        let form = if self.constructed {
            "constructed"
        } else {
            "primitive"
        };
        write!(f, "[{class}{}] ({form})", self.number)
    }
}
