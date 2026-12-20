// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::error::RuleError;
use crate::view::ByteSink;

/// Number of bytes required to encode `v` as minimal unsigned LEB128.
#[inline]
pub const fn varint_len_u64(mut v: u64) -> usize {
    let mut len = 1;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

/// Encode `v` as minimal unsigned LEB128 into `sink`.
#[inline]
pub fn write_varint_u64(mut v: u64, sink: &mut impl ByteSink) -> Result<(), RuleError> {
    let mut buf = [0u8; 10];
    let mut idx = 0;
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            buf[idx] = byte;
            idx += 1;
            break;
        }
        buf[idx] = byte | 0x80;
        idx += 1;
    }
    sink.write(&buf[..idx])
}

/// Encode `v` (`u32`) as minimal unsigned LEB128 into `sink`.
#[inline]
pub fn write_varint_u32(v: u32, sink: &mut impl ByteSink) -> Result<(), RuleError> {
    write_varint_u64(u64::from(v), sink)
}

/// Decode a minimal unsigned LEB128 `u64`, rejecting non-minimal encodings and overflows.
pub fn read_varint_u64(input: &mut &[u8]) -> Result<u64, RuleError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for byte_idx in 0..10 {
        let (&b, rest) = input.split_first().ok_or(RuleError::UnexpectedEof)?;
        *input = rest;
        if byte_idx == 9 && b > 1 {
            return Err(RuleError::NonCanonicalVarint);
        }
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            if varint_len_u64(result) != byte_idx + 1
                && !crate::sim::mutated(crate::sim::Canary::AllowNonMinimalVarint)
            {
                return Err(RuleError::NonCanonicalVarint);
            }
            return Ok(result);
        }
        shift += 7;
    }
    Err(RuleError::NonCanonicalVarint)
}

/// Decode a minimal unsigned LEB128 `u32`.
pub fn read_varint_u32(input: &mut &[u8]) -> Result<u32, RuleError> {
    let v = read_varint_u64(input)?;
    u32::try_from(v).map_err(|_| RuleError::NonCanonicalVarint)
}

/// Decode a minimal unsigned LEB128 `usize`.
pub fn read_varint_usize(input: &mut &[u8]) -> Result<usize, RuleError> {
    let v = read_varint_u64(input)?;
    usize::try_from(v).map_err(|_| RuleError::LengthOverflow)
}

/// Validate that `raw` is a well-formed protobuf varint (1..=10 bytes, terminated at last byte).
pub fn is_valid_wire_varint(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.len() > 10 {
        return false;
    }
    for (idx, &b) in raw.iter().enumerate() {
        let is_last = idx + 1 == raw.len();
        if is_last {
            if b & 0x80 != 0 {
                return false;
            }
            if idx == 9 && b > 1 {
                return false;
            }
        } else if b & 0x80 == 0 {
            return false;
        }
    }
    true
}
