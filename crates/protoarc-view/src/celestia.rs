// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Celestia 512-byte Data Availability (DA) share views and zero-re-serialization Cosmos
//! `TxRaw` protobuf wire envelope views over [`Bytes`].
//!
//! - [`read_share_namespace`] reads **strictly 29 bytes** `[share_index * 512 .. +29)` out of
//!   an arbitrary multi-megabyte share stream (`Pages` or `InTree`) without touching the
//!   remaining 483 payload bytes or any neighboring share.
//! - [`decode_share`] decodes a full 512-byte Celestia v0/v1 DA share with disjoint header
//!   and payload `ByteRegion`s.
//! - [`decode_tx_raw`] inspects `cosmos.tx.v1beta1.TxRaw` envelopes (`body_bytes`, `auth_info_bytes`,
//!   and `signatures`) directly over signed wire bytes without re-serializing or breaking signatures.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_tree::{FieldPath, FieldValue, PathStep, ProtoNode, RedactionMode, Scalar};

use crate::{ByteRegion, Bytes, Derived, Part, Piece, Read, Refusal, Traced, View};

/// Standard Celestia DA share size in bytes (`512`).
pub const SHARE_SIZE: u64 = 512;
/// Celestia namespace size: 1-byte version + 28-byte ID (`29`).
pub const NAMESPACE_SIZE: u64 = 29;
/// Celestia v1 share signer length (`20` bytes).
pub const SIGNER_SIZE: u64 = 20;

/// Field numbers for [`decode_share`] views.
pub mod share_field {
    pub const NAMESPACE_VERSION: u32 = 1;
    pub const NAMESPACE_ID: u32 = 2;
    pub const INFO_BYTE: u32 = 3;
    pub const SHARE_VERSION: u32 = 4;
    pub const IS_SEQUENCE_START: u32 = 5;
    pub const SEQUENCE_LEN: u32 = 6;
    pub const SIGNER: u32 = 7;
    pub const PAYLOAD: u32 = 8;
}

/// Field numbers for [`decode_tx_raw`] (`cosmos.tx.v1beta1.TxRaw`).
pub mod tx_raw_field {
    pub const BODY_BYTES: u32 = 1;
    pub const AUTH_INFO_BYTES: u32 = 2;
    pub const SIGNATURES: u32 = 3;
}

/// Read ONLY the 29-byte namespace (`version[1] || id[28]`) of share `share_index` inside
/// `bytes` (`SHARE_SIZE = 512` stride).
///
/// Touches **strictly** `[share_index * 512 .. share_index * 512 + 29)` — 5.7% of a share —
/// with zero dependency on share payload bytes or any neighboring shares.
pub fn read_share_namespace(bytes: &dyn Bytes, share_index: u64) -> Read<([u8; 29], Part)> {
    let traced = Traced::new(bytes);
    let outcome = read_share_namespace_inner(&traced, share_index);
    Read {
        outcome,
        read: traced.into_region(),
    }
}

fn read_share_namespace_inner(
    bytes: &dyn Bytes,
    share_index: u64,
) -> Result<([u8; 29], Part), Refusal> {
    let base = share_index
        .checked_mul(SHARE_SIZE)
        .ok_or_else(|| Refusal::new(u64::MAX, "share_index byte offset overflow"))?;
    let end = base + NAMESPACE_SIZE;
    if !bytes.has(end) {
        return Err(Refusal::new(
            base,
            format!("share {share_index} namespace runs past end"),
        ));
    }
    let raw = bytes.read(base..end)?;
    let mut ns = [0u8; 29];
    ns.copy_from_slice(&raw);
    let bits = base * 8..end * 8;
    Ok((
        ns,
        Part {
            carrier: bytes.carrier(bits.clone()),
            read: bytes.read_region(bits),
        },
    ))
}

/// Decode one 512-byte Celestia v0 or v1 DA share at `share_index` into a [`View`].
pub fn decode_share(bytes: &dyn Bytes, share_index: u64) -> Read<View> {
    let traced = Traced::new(bytes);
    let outcome = decode_share_inner(&traced, share_index);
    Read {
        outcome,
        read: traced.into_region(),
    }
}

fn decode_share_inner(bytes: &dyn Bytes, share_index: u64) -> Result<View, Refusal> {
    let base = share_index
        .checked_mul(SHARE_SIZE)
        .ok_or_else(|| Refusal::new(u64::MAX, "share_index overflow"))?;
    let share_end = base + SHARE_SIZE;
    if !bytes.has(share_end) {
        return Err(Refusal::new(
            base,
            format!("share {share_index} requires 512 bytes"),
        ));
    }

    let mut fields = BTreeMap::new();
    let mut parts = BTreeMap::new();
    let mut shape = ByteRegion::new();

    // Byte 0: namespace version; bytes 1..29: namespace id.
    let ns_ver = bytes.read(base..base + 1)?[0];
    let ns_id = bytes.read(base + 1..base + NAMESPACE_SIZE)?.into_owned();
    let info = bytes.read(base + 29..base + 30)?[0];
    let share_version = info >> 1;
    let is_seq_start = (info & 1) != 0;
    if share_version > 1 {
        return Err(Refusal::new(
            base + 29,
            format!("unsupported Celestia share version {share_version}"),
        ));
    }

    let info_bits = (base + 29) * 8..(base + 30) * 8;
    let info_reg = bytes.read_region(info_bits.clone());
    shape.add_all(&info_reg);

    fields.insert(
        share_field::NAMESPACE_VERSION,
        FieldValue::Scalar(Scalar::Uint32(u32::from(ns_ver))),
    );
    parts.insert(
        FieldPath::fields(&[share_field::NAMESPACE_VERSION]),
        Part {
            carrier: bytes.carrier(base * 8..(base + 1) * 8),
            read: bytes.read_region(base * 8..(base + 1) * 8),
        },
    );

    fields.insert(share_field::NAMESPACE_ID, FieldValue::Bytes(ns_id.into()));
    parts.insert(
        FieldPath::fields(&[share_field::NAMESPACE_ID]),
        Part {
            carrier: bytes.carrier((base + 1) * 8..(base + NAMESPACE_SIZE) * 8),
            read: bytes.read_region((base + 1) * 8..(base + NAMESPACE_SIZE) * 8),
        },
    );

    fields.insert(
        share_field::INFO_BYTE,
        FieldValue::Scalar(Scalar::Uint32(u32::from(info))),
    );
    parts.insert(
        FieldPath::fields(&[share_field::INFO_BYTE]),
        Part {
            carrier: bytes.carrier(info_bits.clone()),
            read: info_reg.clone(),
        },
    );
    fields.insert(
        share_field::SHARE_VERSION,
        FieldValue::Scalar(Scalar::Uint32(u32::from(share_version))),
    );
    parts.insert(
        FieldPath::fields(&[share_field::SHARE_VERSION]),
        Part {
            carrier: bytes.carrier(info_bits.clone()),
            read: info_reg.clone(),
        },
    );
    fields.insert(
        share_field::IS_SEQUENCE_START,
        FieldValue::Scalar(Scalar::Bool(is_seq_start)),
    );
    parts.insert(
        FieldPath::fields(&[share_field::IS_SEQUENCE_START]),
        Part {
            carrier: bytes.carrier(info_bits),
            read: info_reg.clone(),
        },
    );

    let mut payload_start = base + 30;
    if is_seq_start {
        let seq_bytes = bytes.read(payload_start..payload_start + 4)?;
        let seq_len = u32::from_be_bytes([seq_bytes[0], seq_bytes[1], seq_bytes[2], seq_bytes[3]]);
        let seq_bits = payload_start * 8..(payload_start + 4) * 8;
        let mut seq_read = info_reg.clone();
        seq_read.add_all(&bytes.read_region(seq_bits.clone()));
        fields.insert(
            share_field::SEQUENCE_LEN,
            FieldValue::Scalar(Scalar::Uint32(seq_len)),
        );
        parts.insert(
            FieldPath::fields(&[share_field::SEQUENCE_LEN]),
            Part {
                carrier: bytes.carrier(seq_bits),
                read: seq_read,
            },
        );
        payload_start += 4;

        if share_version == 1 {
            let signer = bytes
                .read(payload_start..payload_start + SIGNER_SIZE)?
                .into_owned();
            let signer_bits = payload_start * 8..(payload_start + SIGNER_SIZE) * 8;
            let mut signer_read = info_reg.clone();
            signer_read.add_all(&bytes.read_region(signer_bits.clone()));
            fields.insert(share_field::SIGNER, FieldValue::Bytes(signer.into()));
            parts.insert(
                FieldPath::fields(&[share_field::SIGNER]),
                Part {
                    carrier: bytes.carrier(signer_bits),
                    read: signer_read,
                },
            );
            payload_start += SIGNER_SIZE;
        }
    }

    let payload = bytes.read(payload_start..share_end)?.into_owned();
    let payload_bits = payload_start * 8..share_end * 8;
    let mut payload_read = info_reg;
    payload_read.add_all(&bytes.read_region(payload_bits.clone()));
    fields.insert(share_field::PAYLOAD, FieldValue::Bytes(payload.into()));
    parts.insert(
        FieldPath::fields(&[share_field::PAYLOAD]),
        Part {
            carrier: bytes.carrier(payload_bits),
            read: payload_read,
        },
    );

    Ok(View {
        node: ProtoNode::new(RedactionMode::None, fields, Vec::new()),
        parts,
        shape,
        rest: ByteRegion::new(),
    })
}

/// Extract the payload slice of Celestia DA share `share_index` as a [`Derived`] source so
/// inner payloads (such as a `TxRaw` or protobuf blob) compose with tracked regions.
pub fn share_payload(bytes: &dyn Bytes, share_index: u64) -> Result<Derived<'_>, Refusal> {
    let base = share_index
        .checked_mul(SHARE_SIZE)
        .ok_or_else(|| Refusal::new(u64::MAX, "share_index overflow"))?;
    let share_end = base + SHARE_SIZE;
    if !bytes.has(share_end) {
        return Err(Refusal::new(base, "share shorter than 512 bytes"));
    }
    let info = bytes.read(base + 29..base + 30)?[0];
    let share_version = info >> 1;
    let is_seq_start = (info & 1) != 0;
    if share_version > 1 {
        return Err(Refusal::new(
            base + 29,
            "unsupported Celestia share version",
        ));
    }
    let because = bytes.read_region((base + 29) * 8..(base + 30) * 8);
    let mut start = base + 30;
    if is_seq_start {
        start += 4;
        if share_version == 1 {
            start += SIGNER_SIZE;
        }
    }
    let raw = bytes.read(start..share_end)?.into_owned();
    let len = raw.len() as u64;
    let piece = Piece {
        bytes: 0..len,
        from: start..share_end,
        unit: (1, 1),
        because: because.clone(),
    };
    Derived::new(bytes, raw, vec![piece], because)
}

// ── Zero-Re-Serialization Cosmos `TxRaw` Wire Envelope View ──────────────────

fn read_varint(bytes: &dyn Bytes, at: u64, limit: u64) -> Result<(u64, u64), Refusal> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut cur = at;
    loop {
        if cur >= limit || !bytes.has(cur + 1) {
            return Err(Refusal::new(cur, "truncated protobuf varint"));
        }
        let b = bytes.read(cur..cur + 1)?[0];
        cur += 1;
        if shift == 63 && b > 1 {
            return Err(Refusal::new(at, "protobuf varint exceeds u64"));
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            // Minimal varint check: multi-byte varints must not terminate with 0x00.
            if cur - at > 1 && b == 0 {
                return Err(Refusal::new(at, "non-minimal protobuf varint"));
            }
            return Ok((val, cur));
        }
        shift += 7;
        if shift >= 64 {
            return Err(Refusal::new(at, "protobuf varint too long"));
        }
    }
}

/// Decode a `cosmos.tx.v1beta1.TxRaw` protobuf wire message (`body_bytes = 1`,
/// `auth_info_bytes = 2`, `repeated bytes signatures = 3`) directly over signed bytes with
/// zero re-serialization and exact per-field `carrier` / `read` [`ByteRegion`]s.
pub fn decode_tx_raw(bytes: &dyn Bytes) -> Read<View> {
    let traced = Traced::new(bytes);
    let outcome = decode_tx_raw_inner(&traced);
    Read {
        outcome,
        read: traced.into_region(),
    }
}

fn decode_tx_raw_inner(bytes: &dyn Bytes) -> Result<View, Refusal> {
    let total = bytes.len();
    let mut fields = BTreeMap::new();
    let mut parts = BTreeMap::new();
    let mut shape = ByteRegion::new();
    let mut framing = ByteRegion::new();
    let mut sigs: Vec<FieldValue> = Vec::new();
    let mut seen_body = false;
    let mut seen_auth = false;

    let mut cur = 0u64;
    while cur < total {
        let tag_start = cur;
        let (tag, after_tag) = read_varint(bytes, cur, total)?;
        let fnum = u32::try_from(tag >> 3)
            .map_err(|_| Refusal::new(tag_start, "invalid protobuf field number"))?;
        let wire_type = (tag & 0x7) as u8;
        if wire_type != 2 || !matches!(fnum, 1..=3) {
            return Err(Refusal::new(
                tag_start,
                format!("TxRaw expects length-delimited fields 1..=3, got #{fnum} wt={wire_type}"),
            ));
        }
        let (len, payload_start) = read_varint(bytes, after_tag, total)?;
        let payload_end = payload_start
            .checked_add(len)
            .filter(|&e| e <= total)
            .ok_or_else(|| Refusal::new(after_tag, "TxRaw field length runs past end"))?;

        let hdr_reg = bytes.read_region(tag_start * 8..payload_start * 8);
        shape.add_all(&hdr_reg);

        let payload = bytes.read(payload_start..payload_end)?.into_owned();
        let carrier = bytes.carrier(payload_start * 8..payload_end * 8);
        let mut read = framing.clone();
        read.add_all(&hdr_reg);
        read.add_all(&bytes.read_region(payload_start * 8..payload_end * 8));

        match fnum {
            tx_raw_field::BODY_BYTES => {
                if seen_body {
                    return Err(Refusal::new(tag_start, "duplicate TxRaw.body_bytes"));
                }
                seen_body = true;
                fields.insert(fnum, FieldValue::Bytes(payload.into()));
                parts.insert(FieldPath::fields(&[fnum]), Part { carrier, read });
            }
            tx_raw_field::AUTH_INFO_BYTES => {
                if seen_auth {
                    return Err(Refusal::new(tag_start, "duplicate TxRaw.auth_info_bytes"));
                }
                seen_auth = true;
                fields.insert(fnum, FieldValue::Bytes(payload.into()));
                parts.insert(FieldPath::fields(&[fnum]), Part { carrier, read });
            }
            tx_raw_field::SIGNATURES => {
                let idx = sigs.len();
                sigs.push(FieldValue::Bytes(payload.into()));
                parts.insert(
                    FieldPath::new(vec![PathStep::index(fnum, idx)]),
                    Part { carrier, read },
                );
            }
            _ => unreachable!(),
        }

        // Subsequent field positions depend only on this field's tag+length header, NOT its body!
        framing.add_all(&hdr_reg);
        cur = payload_end;
    }

    if !sigs.is_empty() {
        fields.insert(
            tx_raw_field::SIGNATURES,
            FieldValue::Repeated(Arc::from(sigs)),
        );
    }

    Ok(View {
        node: ProtoNode::new(RedactionMode::None, fields, Vec::new()),
        parts,
        shape,
        rest: ByteRegion::new(),
    })
}

/// Extract `TxRaw.body_bytes` (field 1) or `TxRaw.auth_info_bytes` (field 2) as a [`Derived`]
/// byte source without mutating or re-encoding the outer signed transaction bytes.
///
/// Validates the full enclosing `TxRaw` wire envelope identically to [`decode_tx_raw`] (valid
/// length-delimited fields `1..=3`, minimal varints, no duplicate singular fields, exact
/// length bounds) so malformed envelopes are always refused.
pub fn tx_raw_field_bytes(bytes: &dyn Bytes, target_field: u32) -> Result<Derived<'_>, Refusal> {
    if !matches!(
        target_field,
        tx_raw_field::BODY_BYTES | tx_raw_field::AUTH_INFO_BYTES
    ) {
        return Err(Refusal::new(
            0,
            "target_field must be 1 (body) or 2 (auth_info)",
        ));
    }
    let total = bytes.len();
    let mut because = bytes.read_region(total * 8..total * 8 + 1);
    let mut seen_body = false;
    let mut seen_auth = false;
    let mut found: Option<(u64, u64)> = None;
    let mut cur = 0u64;
    while cur < total {
        let tag_start = cur;
        let (tag, after_tag) = read_varint(bytes, cur, total)?;
        let fnum =
            u32::try_from(tag >> 3).map_err(|_| Refusal::new(tag_start, "invalid field number"))?;
        let wire_type = (tag & 0x7) as u8;
        if wire_type != 2 || !matches!(fnum, 1..=3) {
            return Err(Refusal::new(tag_start, "unexpected wire field in TxRaw"));
        }
        let (len, payload_start) = read_varint(bytes, after_tag, total)?;
        let payload_end = payload_start
            .checked_add(len)
            .filter(|&e| e <= total)
            .ok_or_else(|| Refusal::new(after_tag, "TxRaw field runs past end"))?;
        because.add_all(&bytes.read_region(tag_start * 8..payload_start * 8));
        match fnum {
            tx_raw_field::BODY_BYTES => {
                if seen_body {
                    return Err(Refusal::new(tag_start, "duplicate TxRaw.body_bytes"));
                }
                seen_body = true;
            }
            tx_raw_field::AUTH_INFO_BYTES => {
                if seen_auth {
                    return Err(Refusal::new(tag_start, "duplicate TxRaw.auth_info_bytes"));
                }
                seen_auth = true;
            }
            tx_raw_field::SIGNATURES => {}
            _ => unreachable!(),
        }
        if fnum == target_field {
            found = Some((payload_start, payload_end));
        }
        cur = payload_end;
    }
    let (payload_start, payload_end) =
        found.ok_or_else(|| Refusal::new(total, format!("TxRaw missing field #{target_field}")))?;
    let raw = bytes.read(payload_start..payload_end)?.into_owned();
    let len = raw.len() as u64;
    let pieces = if len == 0 {
        Vec::new()
    } else {
        vec![Piece {
            bytes: 0..len,
            from: payload_start..payload_end,
            unit: (1, 1),
            because: because.clone(),
        }]
    };
    Derived::new(bytes, raw, pieces, because)
}

/// Encode a canonical `cosmos.tx.v1beta1.TxRaw` wire message (helper for tests & benchmarks).
pub fn encode_tx_raw(body_bytes: &[u8], auth_info_bytes: &[u8], signatures: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    write_ld(&mut out, tx_raw_field::BODY_BYTES, body_bytes);
    write_ld(&mut out, tx_raw_field::AUTH_INFO_BYTES, auth_info_bytes);
    for sig in signatures {
        write_ld(&mut out, tx_raw_field::SIGNATURES, sig);
    }
    out
}

fn write_ld(out: &mut Vec<u8>, field_number: u32, payload: &[u8]) {
    write_varint(out, (u64::from(field_number) << 3) | 2);
    write_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}
