// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict canonical Ethereum RLP (and EIP-2718 typed transaction) views over [`Bytes`].
//!
//! Decodes RLP items into a [`View`] (`ProtoNode`) while recording per-item `carrier`
//! (payload bytes) and `read` (every prefix/length byte that decided the item's position and
//! value) [`ByteRegion`]s. Refuses non-canonical encodings (single byte `< 0x80` wrapped with
//! `0x81`, leading zero bytes in multi-byte length prefixes, non-minimal short lengths,
//! excessive nesting, and trailing bytes).

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use protoarc_tree::{FieldPath, FieldValue, NodeRef, PathStep, ProtoNode, RedactionMode, Scalar};

use crate::{ByteRegion, Bytes, Derived, Part, Piece, Read, Refusal, Traced, View};

/// Maximum RLP list nesting depth before refusal.
pub const MAX_DEPTH: usize = 64;

/// Field number for a byte-string payload on an `RlpItem` node.
pub const BYTES: u32 = 1;
/// Field number for child items on an `RlpItem` list node.
pub const ITEMS: u32 = 2;

/// Field numbers for [`eip1559_tx`] views.
pub mod tx_field {
    pub const TX_TYPE: u32 = 1;
    pub const CHAIN_ID: u32 = 2;
    pub const NONCE: u32 = 3;
    pub const MAX_PRIORITY_FEE: u32 = 4;
    pub const MAX_FEE: u32 = 5;
    pub const GAS_LIMIT: u32 = 6;
    pub const TO: u32 = 7;
    pub const VALUE: u32 = 8;
    pub const DATA: u32 = 9;
    pub const ACCESS_LIST_RAW: u32 = 10;
    pub const Y_PARITY: u32 = 11;
    pub const R: u32 = 12;
    pub const S: u32 = 13;
}

/// Raw RLP header classification at byte position `at`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Header {
    is_list: bool,
    header_range: Range<u64>,
    payload_range: Range<u64>,
}

fn read_header(bytes: &dyn Bytes, at: u64, limit: u64) -> Result<Header, Refusal> {
    if at >= limit || !bytes.has(at + 1) {
        return Err(Refusal::new(at, "unexpected end of RLP item"));
    }
    let prefix = bytes.read(at..at + 1)?[0];
    match prefix {
        0x00..=0x7f => Ok(Header {
            is_list: false,
            header_range: at..at + 1,
            payload_range: at..at + 1,
        }),
        0x80..=0xb7 => {
            let len = u64::from(prefix - 0x80);
            let start = at + 1;
            let end = start
                .checked_add(len)
                .ok_or_else(|| Refusal::new(at, "RLP length overflow"))?;
            if end > limit || !bytes.has(end) {
                return Err(Refusal::new(at, "RLP short string runs past end"));
            }
            if len == 1 {
                let b = bytes.read(start..end)?[0];
                if b < 0x80 {
                    return Err(Refusal::new(
                        at,
                        "non-canonical RLP: single byte < 0x80 must not have 0x81 prefix",
                    ));
                }
            }
            Ok(Header {
                is_list: false,
                header_range: at..start,
                payload_range: start..end,
            })
        }
        0xb8..=0xbf => {
            let len_of_len = usize::from(prefix - 0xb7);
            let len_start = at + 1;
            let len_end = len_start + len_of_len as u64;
            if len_end > limit || !bytes.has(len_end) {
                return Err(Refusal::new(at, "RLP long string length runs past end"));
            }
            let len_bytes = bytes.read(len_start..len_end)?;
            let len = parse_be_len(at, &len_bytes)?;
            if len < 56 {
                return Err(Refusal::new(
                    at,
                    "non-canonical RLP: long string prefix used for length < 56",
                ));
            }
            let end = len_end
                .checked_add(len)
                .ok_or_else(|| Refusal::new(at, "RLP length overflow"))?;
            if end > limit || !bytes.has(end) {
                return Err(Refusal::new(at, "RLP long string payload runs past end"));
            }
            Ok(Header {
                is_list: false,
                header_range: at..len_end,
                payload_range: len_end..end,
            })
        }
        0xc0..=0xf7 => {
            let len = u64::from(prefix - 0xc0);
            let start = at + 1;
            let end = start
                .checked_add(len)
                .ok_or_else(|| Refusal::new(at, "RLP list length overflow"))?;
            if end > limit || !bytes.has(end) {
                return Err(Refusal::new(at, "RLP short list runs past end"));
            }
            Ok(Header {
                is_list: true,
                header_range: at..start,
                payload_range: start..end,
            })
        }
        0xf8..=0xff => {
            let len_of_len = usize::from(prefix - 0xf7);
            let len_start = at + 1;
            let len_end = len_start + len_of_len as u64;
            if len_end > limit || !bytes.has(len_end) {
                return Err(Refusal::new(at, "RLP long list length runs past end"));
            }
            let len_bytes = bytes.read(len_start..len_end)?;
            let len = parse_be_len(at, &len_bytes)?;
            if len < 56 {
                return Err(Refusal::new(
                    at,
                    "non-canonical RLP: long list prefix used for length < 56",
                ));
            }
            let end = len_end
                .checked_add(len)
                .ok_or_else(|| Refusal::new(at, "RLP list length overflow"))?;
            if end > limit || !bytes.has(end) {
                return Err(Refusal::new(at, "RLP long list payload runs past end"));
            }
            Ok(Header {
                is_list: true,
                header_range: at..len_end,
                payload_range: len_end..end,
            })
        }
    }
}

fn parse_be_len(at: u64, bytes: &[u8]) -> Result<u64, Refusal> {
    if bytes.is_empty() || bytes[0] == 0 {
        return Err(Refusal::new(
            at,
            "non-canonical RLP: leading zero byte in length",
        ));
    }
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | u64::from(b);
    }
    Ok(v)
}

fn bits_of(range: &Range<u64>) -> Range<u64> {
    range.start * 8..range.end * 8
}

/// Decode one canonical RLP value (byte string or recursive list) covering all of `bytes`.
pub fn decode(bytes: &dyn Bytes) -> Read<View> {
    let traced = Traced::new(bytes);
    let outcome = decode_inner(&traced);
    Read {
        outcome,
        read: traced.into_region(),
    }
}

fn decode_inner(bytes: &dyn Bytes) -> Result<View, Refusal> {
    let total = bytes.len();
    if total == 0 {
        return Err(Refusal::new(0, "empty RLP input"));
    }
    let mut parts = BTreeMap::new();
    let mut shape = ByteRegion::new();
    let mut path = Vec::new();
    let (node, end) = decode_item(
        bytes,
        0,
        total,
        0,
        &ByteRegion::new(),
        &mut path,
        &mut parts,
        &mut shape,
    )?;
    if end != total {
        return Err(Refusal::new(end, "trailing bytes after RLP item"));
    }
    Ok(View {
        node,
        parts,
        shape,
        rest: ByteRegion::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_item(
    bytes: &dyn Bytes,
    at: u64,
    limit: u64,
    depth: usize,
    framing: &ByteRegion,
    path: &mut Vec<PathStep>,
    parts: &mut BTreeMap<FieldPath, Part>,
    shape: &mut ByteRegion,
) -> Result<(ProtoNode, u64), Refusal> {
    if depth > MAX_DEPTH {
        return Err(Refusal::new(at, "RLP nesting exceeds maximum depth"));
    }
    let hdr = read_header(bytes, at, limit)?;
    let hdr_region = bytes.read_region(bits_of(&hdr.header_range));
    shape.add_all(&hdr_region);

    let mut item_framing = framing.clone();
    item_framing.add_all(&hdr_region);

    let mut fields = BTreeMap::new();
    if !hdr.is_list {
        let payload = bytes.read(hdr.payload_range.clone())?.into_owned();
        let carrier = bytes.carrier(bits_of(&hdr.payload_range));
        let mut read = item_framing;
        read.add_all(&bytes.read_region(bits_of(&hdr.payload_range)));

        path.push(PathStep::field(BYTES));
        parts.insert(FieldPath::new(path.clone()), Part { carrier, read });
        path.pop();

        fields.insert(BYTES, FieldValue::Bytes(payload.into()));
        let node = ProtoNode::new(RedactionMode::None, fields, Vec::new());
        return Ok((node, hdr.payload_range.end));
    }

    let mut children = Vec::new();
    let mut cursor = hdr.payload_range.start;
    let mut running_framing = item_framing;
    let mut idx = 0usize;
    while cursor < hdr.payload_range.end {
        let child_hdr = read_header(bytes, cursor, hdr.payload_range.end)?;
        path.push(PathStep::index(ITEMS, idx));
        let (child_node, child_end) = decode_item(
            bytes,
            cursor,
            hdr.payload_range.end,
            depth + 1,
            &running_framing,
            path,
            parts,
            shape,
        )?;
        path.pop();
        children.push(FieldValue::Message(NodeRef::Hot(Arc::new(child_node))));
        // Subsequent sibling positions depend on this child's header length bytes.
        running_framing.add_all(&bytes.read_region(bits_of(&child_hdr.header_range)));
        cursor = child_end;
        idx += 1;
    }
    if cursor != hdr.payload_range.end {
        return Err(Refusal::new(cursor, "RLP list child overran list boundary"));
    }
    if !children.is_empty() {
        fields.insert(ITEMS, FieldValue::Repeated(Arc::from(children)));
    }
    let node = ProtoNode::new(RedactionMode::None, fields, Vec::new());
    Ok((node, hdr.payload_range.end))
}

/// Decode an Ethereum EIP-1559 (`0x02 || rlp([chain_id, nonce, max_priority_fee, max_fee,
/// gas_limit, to, value, data, access_list, y_parity, r, s])`) transaction into a typed
/// [`View`] while keeping the signed RLP bytes verbatim.
///
/// Notice the `read` region for each field includes only the outer tx header + prior field
/// length prefixes + that field's own bytes — never the *content* of untouched sibling fields
/// (so mutating `data` does not touch `nonce`, `to`, or `value`'s `read` regions when `data`
/// length is unchanged).
pub fn eip1559_tx(bytes: &dyn Bytes) -> Read<View> {
    let traced = Traced::new(bytes);
    let outcome = eip1559_tx_inner(&traced);
    Read {
        outcome,
        read: traced.into_region(),
    }
}

fn eip1559_tx_inner(bytes: &dyn Bytes) -> Result<View, Refusal> {
    let total = bytes.len();
    if total < 2 {
        return Err(Refusal::new(0, "EIP-1559 tx too short"));
    }
    let tx_type = bytes.read(0..1)?[0];
    if tx_type != 0x02 {
        return Err(Refusal::new(
            0,
            format!("expected EIP-1559 type byte 0x02, found 0x{tx_type:02x}"),
        ));
    }
    let type_reg = bytes.read_region(0..8);
    let list_hdr = read_header(bytes, 1, total)?;
    if !list_hdr.is_list {
        return Err(Refusal::new(1, "EIP-1559 payload must be an RLP list"));
    }
    if list_hdr.payload_range.end != total {
        return Err(Refusal::new(
            list_hdr.payload_range.end,
            "trailing bytes after EIP-1559 tx",
        ));
    }

    let mut shape = type_reg.clone();
    shape.add_all(&bytes.read_region(bits_of(&list_hdr.header_range)));
    let mut framing = shape.clone();

    let mut fields = BTreeMap::new();
    let mut parts = BTreeMap::new();
    fields.insert(tx_field::TX_TYPE, FieldValue::Scalar(Scalar::Uint32(2)));
    parts.insert(
        FieldPath::fields(&[tx_field::TX_TYPE]),
        Part {
            carrier: bytes.carrier(0..8),
            read: type_reg,
        },
    );

    const FIELD_SPECS: [(u32, bool); 12] = [
        (tx_field::CHAIN_ID, false),
        (tx_field::NONCE, false),
        (tx_field::MAX_PRIORITY_FEE, false),
        (tx_field::MAX_FEE, false),
        (tx_field::GAS_LIMIT, false),
        (tx_field::TO, false),
        (tx_field::VALUE, false),
        (tx_field::DATA, false),
        (tx_field::ACCESS_LIST_RAW, true),
        (tx_field::Y_PARITY, false),
        (tx_field::R, false),
        (tx_field::S, false),
    ];

    let mut cursor = list_hdr.payload_range.start;
    for (fnum, expect_list) in FIELD_SPECS {
        let hdr = read_header(bytes, cursor, list_hdr.payload_range.end)?;
        if hdr.is_list != expect_list {
            return Err(Refusal::new(
                cursor,
                format!("unexpected RLP kind for tx field #{fnum}"),
            ));
        }
        let hdr_reg = bytes.read_region(bits_of(&hdr.header_range));
        shape.add_all(&hdr_reg);

        let val_range = if expect_list {
            cursor..hdr.payload_range.end
        } else {
            hdr.payload_range.clone()
        };
        let raw = bytes.read(val_range.clone())?.into_owned();
        let carrier = bytes.carrier(bits_of(&val_range));
        let mut read = framing.clone();
        read.add_all(&hdr_reg);
        read.add_all(&bytes.read_region(bits_of(&val_range)));

        fields.insert(fnum, FieldValue::Bytes(raw.into()));
        parts.insert(FieldPath::fields(&[fnum]), Part { carrier, read });

        // Later fields depend only on the header length of this field, NOT its body bytes.
        framing.add_all(&hdr_reg);
        cursor = hdr.payload_range.end;
    }
    if cursor != list_hdr.payload_range.end {
        return Err(Refusal::new(
            cursor,
            "EIP-1559 tx list has more than 12 items",
        ));
    }

    Ok(View {
        node: ProtoNode::new(RedactionMode::None, fields, Vec::new()),
        parts,
        shape,
        rest: ByteRegion::new(),
    })
}

/// Validate canonical RLP framing recursively up to [`MAX_DEPTH`] and accumulate all framing
/// header regions into `because`.
fn validate_canonical_item(
    bytes: &dyn Bytes,
    at: u64,
    limit: u64,
    depth: usize,
    because: &mut ByteRegion,
) -> Result<u64, Refusal> {
    if depth > MAX_DEPTH {
        return Err(Refusal::new(at, "RLP nesting exceeds maximum depth"));
    }
    let hdr = read_header(bytes, at, limit)?;
    because.add_all(&bytes.read_region(bits_of(&hdr.header_range)));
    if hdr.is_list {
        let mut cursor = hdr.payload_range.start;
        while cursor < hdr.payload_range.end {
            cursor =
                validate_canonical_item(bytes, cursor, hdr.payload_range.end, depth + 1, because)?;
        }
        if cursor != hdr.payload_range.end {
            return Err(Refusal::new(cursor, "RLP list child overran list boundary"));
        }
    }
    Ok(hdr.payload_range.end)
}

/// Extract item `index` of a top-level RLP list as a [`Derived`] byte source so nested
/// decoders (for example RLP receipts or ABI-encoded calldata) compose with tracked regions.
///
/// Validates exact outer list length (no trailing bytes) and canonical RLP framing across
/// every item in the list identically to [`decode`].
pub fn list_item_bytes(bytes: &dyn Bytes, index: usize) -> Result<Derived<'_>, Refusal> {
    let total = bytes.len();
    let list_hdr = read_header(bytes, 0, total)?;
    if !list_hdr.is_list {
        return Err(Refusal::new(0, "expected top-level RLP list"));
    }
    if list_hdr.payload_range.end != total {
        return Err(Refusal::new(
            list_hdr.payload_range.end,
            "trailing bytes after top-level RLP list",
        ));
    }
    let mut because = bytes.read_region(bits_of(&list_hdr.header_range));
    because.add_all(&bytes.read_region(total * 8..total * 8 + 1));

    let mut target: Option<Range<u64>> = None;
    let mut cursor = list_hdr.payload_range.start;
    let mut cur_idx = 0usize;
    while cursor < list_hdr.payload_range.end {
        let hdr = read_header(bytes, cursor, list_hdr.payload_range.end)?;
        if cur_idx == index {
            if hdr.is_list {
                return Err(Refusal::new(
                    cursor,
                    "list_item_bytes target is a nested list, not a byte string",
                ));
            }
            because.add_all(&bytes.read_region(bits_of(&hdr.header_range)));
            target = Some(hdr.payload_range.clone());
            cursor = hdr.payload_range.end;
        } else {
            cursor = validate_canonical_item(
                bytes,
                cursor,
                list_hdr.payload_range.end,
                1,
                &mut because,
            )?;
        }
        cur_idx += 1;
    }
    if cursor != list_hdr.payload_range.end {
        return Err(Refusal::new(cursor, "RLP list child overran list boundary"));
    }
    let payload_range =
        target.ok_or_else(|| Refusal::new(cursor, "RLP list index out of bounds"))?;
    let raw = bytes.read(payload_range.clone())?.into_owned();
    let len = raw.len() as u64;
    let pieces = if len == 0 {
        Vec::new()
    } else {
        vec![Piece {
            bytes: 0..len,
            from: payload_range,
            unit: (1, 1),
            because: because.clone(),
        }]
    };
    Derived::new(bytes, raw, pieces, because)
}

/// Canonical RLP encoder for a single byte slice (useful for tests & benchmarks).
pub fn encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    let mut out = Vec::with_capacity(data.len() + 9);
    encode_length(&mut out, data.len(), 0x80);
    out.extend_from_slice(data);
    out
}

/// Canonical RLP encoder for a minimal big-endian unsigned integer (`0` encodes as empty bytes `0x80`).
pub fn encode_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![0x80];
    }
    let be = v.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(8);
    encode_bytes(&be[first_nz..])
}

/// Canonical RLP encoder for a list of already-encoded RLP items.
pub fn encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(payload_len + 9);
    encode_length(&mut out, payload_len, 0xc0);
    for it in items {
        out.extend_from_slice(it);
    }
    out
}

fn encode_length(out: &mut Vec<u8>, len: usize, base: u8) {
    if len < 56 {
        out.push(base + len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
        let len_bytes = &be[first_nz..];
        out.push(base + 55 + len_bytes.len() as u8);
        out.extend_from_slice(len_bytes);
    }
}
