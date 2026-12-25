// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Base64 (RFC 4648, the standard alphabet, padded), as bytes made from other bytes.

use crate::{Bytes, Derived, Piece, Refusal};

/// The bytes that `text` stands for. Refuses text that is not the one encoding of its bytes: another
/// alphabet, a missing pad, line breaks, or bits set that no byte has.
pub fn decode(text: &dyn Bytes) -> Result<Derived<'_>, Refusal> {
    let len = text.len();
    let all = text.read(0..len)?;
    if !len.is_multiple_of(4) {
        return Err(Refusal::new(len, "a group of four is not complete"));
    }
    let mut out = Vec::with_capacity(all.len() / 4 * 3);
    let last = (all.len() / 4).saturating_sub(1);
    for (group, four) in all.as_chunks::<4>().0.iter().enumerate() {
        let at = group as u64 * 4;
        let pads = four.iter().rev().take_while(|&&c| c == b'=').count();
        if pads > 2 || (pads > 0 && group != last) {
            return Err(Refusal::new(at, "a pad that is not at the end"));
        }
        let mut bits = 0_u32;
        for (place, &character) in four.iter().enumerate() {
            let value = match character {
                b'A'..=b'Z' => character - b'A',
                b'a'..=b'z' => character - b'a' + 26,
                b'0'..=b'9' => character - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if place >= 4 - pads => 0,
                _ => return Err(Refusal::new(at + place as u64, "not in the alphabet")),
            };
            bits = bits << 6 | u32::from(value);
        }
        let bytes = &bits.to_be_bytes()[1..];
        if bytes[3 - pads..].iter().any(|&byte| byte != 0) {
            return Err(Refusal::new(at, "bits that no byte has"));
        }
        out.extend(&bytes[..3 - pads]);
    }
    let piece = Piece {
        bytes: 0..out.len() as u64,
        from: 0..len,
        unit: (3, 4),
        because: Default::default(),
    };
    let pieces = if out.is_empty() { vec![] } else { vec![piece] };
    drop(all);
    // The end of the text, and the pads before it.
    let end = text.read_region(len.saturating_sub(4) * 8..len * 8 + 1);
    Derived::new(text, out, pieces, end)
}
