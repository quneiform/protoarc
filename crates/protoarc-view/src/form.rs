// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `name=value&name=value`, percent-encoded, as in a query and in the body of a form
//! (`application/x-www-form-urlencoded`).

use std::ops::Range;

use crate::{ByteRegion, Bytes, Derived, Piece, Refusal};

/// Where a name and its value are, still encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    pub name: Range<u64>,
    /// Empty and after the name if there is no `=`.
    pub value: Range<u64>,
}

/// The pairs in `within`, in order. A name can be there more than once.
///
/// Where a pair is was decided by every byte of `within` up to its end. [`decode`] is given a range and does
/// not know that: a reader that keeps a value has to add it.
pub fn pairs(bytes: &dyn Bytes, within: Range<u64>) -> Result<Vec<Pair>, Refusal> {
    let text = bytes.read(within.clone())?;
    let mut at = within.start;
    let mut out = Vec::new();
    for pair in text.split(|&byte| byte == b'&') {
        let end = at + pair.len() as u64;
        let name = pair.iter().position(|&byte| byte == b'=');
        let name = name.map_or(end, |len| at + len as u64);
        out.push(Pair {
            name: at..name,
            value: (name + 1).min(end)..end,
        });
        at = end + 1;
    }
    Ok(out)
}

/// The bytes that the text in `from` stands for: `%` and two hex digits are one byte, `+` is a space.
/// Refuses a `%` without two digits, because programs differ in what they make of it.
pub fn decode(bytes: &dyn Bytes, from: Range<u64>) -> Result<Derived<'_>, Refusal> {
    let text = bytes.read(from.clone())?;
    let mut out = Vec::with_capacity(text.len());
    let mut pieces = Vec::with_capacity(text.len());
    let mut at = 0;
    // All before a byte: a percent sign written there would take some of these bytes along. That goes for
    // each byte, so they cannot be one piece.
    let mut before = ByteRegion::new();
    while at < text.len() {
        let (byte, took) = match text[at] {
            b'+' => (b' ', 1),
            b'%' => {
                let digit = |at: usize| (*text.get(at)? as char).to_digit(16);
                let (Some(high), Some(low)) = (digit(at + 1), digit(at + 2)) else {
                    let why = "a percent sign without two hex digits";
                    return Err(Refusal::new(from.start + at as u64, why));
                };
                ((high << 4 | low) as u8, 3)
            }
            other => (other, 1),
        };
        let place = out.len() as u64;
        let source = from.start + at as u64;
        out.push(byte);
        at += took as usize;
        pieces.push(Piece {
            bytes: place..place + 1,
            from: source..source + took,
            unit: (1, took),
            because: before.clone(),
        });
        before.add_all(&bytes.read_region(source * 8..(source + took) * 8));
    }
    drop(text);
    let end: ByteRegion = bytes.read_region(from.start * 8..from.end * 8 + 1);
    Derived::new(bytes, out, pieces, end)
}
