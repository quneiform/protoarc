// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical deterministic Protobuf wire codec (`proto/protoarc/proof.proto`, format v1) for
//! ProtoArc Merkle proofs and Cut commitments.
//!
//! Pure `#![no_std]` + `alloc`, zero `buffa`/`prost` dependency — usable directly inside zkVMs
//! and [`protoarc-wasm`](https://docs.rs/protoarc-wasm), while emitting standard Protobuf wire
//! bytes byte-for-byte identical to the generated `protoarc.proof` messages.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::chunk::ChunkTreeConfig;
use crate::codec::DEFAULT_MAX_DECODE_DEPTH;
use crate::collection::LeafKind;
use crate::cut_index::{
    CutCommitment, CutTransitionJournal, CutTransitionWitness, CutWindowedWashoutProof,
    convert_cut_transition_witness_for, verify_cut_transition_with_rule,
};
use crate::error::RuleError;
use crate::hasher::RuleHasher;
use crate::proof::{
    ByteRangeProof, ChunkLevelSiblings, CollectionLevel, CollectionPath, CollectionProof,
    CollectionSiblings, FieldByteRangeProof, FieldProof, KeyedMapAbsenceProof,
    KeyedMapInclusionProof, KeyedMapPath, KeyedMapSiblingProof, KeyedMapStep,
    KeyedMapUpdateWitness, MapFieldAbsenceProof, ProofStep, ProofValue, WitnessElementEdit,
    WitnessFieldEdit, WitnessMapEdit, WitnessNode,
};
use crate::types::{
    AlgorithmId, ByteRange, FieldKindTag, FieldPath, IndexRange, MapKey, NodeKind, PathStep,
    Scalar, Subscript, TreeHash, UnknownField, WireType,
};
use crate::varint::{read_varint_u64, read_varint_usize, write_varint_u64};
use crate::view::VecSink;

/// Current canonical proof wire format version (`ProofEnvelope.format_version`).
pub const PROOF_WIRE_FORMAT_VERSION: u32 = 1;

/// Self-describing versioned envelope wrapping any canonical ProtoArc proof for wire transport
/// and WASM verification (`protoarc.ProofEnvelope`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ProofEnvelope<D = TreeHash> {
    Field(FieldProof<D>),
    ByteRange(ByteRangeProof<D>),
    FieldByteRange(FieldByteRangeProof<D>),
    Collection(CollectionProof<D>),
    KeyedMapInclusion(KeyedMapInclusionProof<D>),
    KeyedMapAbsence(KeyedMapAbsenceProof<D>),
    MapFieldAbsence(MapFieldAbsenceProof<D>),
    CutWindowedWashout(CutWindowedWashoutProof<D>),
    CutTransition(CutTransitionWitness<D>),
}

// ---------------------------------------------------------------------------
// Primitive Protobuf Wire Helpers
// ---------------------------------------------------------------------------

const WT_VARINT: u8 = 0;
const WT_FIXED64: u8 = 1;
const WT_LEN: u8 = 2;
const WT_FIXED32: u8 = 5;

#[inline]
fn encode_tag(field_number: u32, wire_type: u8, out: &mut Vec<u8>) {
    let key = (u64::from(field_number) << 3) | u64::from(wire_type);
    write_varint(key, out);
}

#[inline]
fn write_varint(v: u64, out: &mut Vec<u8>) {
    let mut sink = VecSink(core::mem::take(out));
    let _ = write_varint_u64(v, &mut sink);
    *out = sink.0;
}

#[inline]
fn write_uint32_implicit(field_number: u32, v: u32, out: &mut Vec<u8>) {
    if v != 0 {
        encode_tag(field_number, WT_VARINT, out);
        write_varint(u64::from(v), out);
    }
}

#[inline]
fn write_uint64_implicit(field_number: u32, v: u64, out: &mut Vec<u8>) {
    if v != 0 {
        encode_tag(field_number, WT_VARINT, out);
        write_varint(v, out);
    }
}

#[inline]
fn write_bool_implicit(field_number: u32, v: bool, out: &mut Vec<u8>) {
    if v {
        encode_tag(field_number, WT_VARINT, out);
        out.push(1);
    }
}

#[inline]
fn write_bytes_field(field_number: u32, bytes: &[u8], out: &mut Vec<u8>) {
    encode_tag(field_number, WT_LEN, out);
    write_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

#[inline]
fn write_bytes_implicit(field_number: u32, bytes: &[u8], out: &mut Vec<u8>) {
    if !bytes.is_empty() {
        write_bytes_field(field_number, bytes, out);
    }
}

#[inline]
fn write_submessage(field_number: u32, f: impl FnOnce(&mut Vec<u8>), out: &mut Vec<u8>) {
    let mut sub = Vec::new();
    f(&mut sub);
    write_bytes_field(field_number, &sub, out);
}

#[inline]
const fn zigzag_encode_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

#[inline]
const fn zigzag_decode_i32(u: u32) -> i32 {
    ((u >> 1) as i32) ^ -((u & 1) as i32)
}

#[inline]
const fn zigzag_encode_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
const fn zigzag_decode_i64(u: u64) -> i64 {
    ((u >> 1) as i64) ^ -((u & 1) as i64)
}

fn read_tag(cur: &mut &[u8]) -> Result<(u32, u8), RuleError> {
    let raw = read_varint_u64(cur)?;
    let wt = (raw & 0x7) as u8;
    let field_u64 = raw >> 3;
    if field_u64 == 0 || field_u64 > u64::from(u32::MAX >> 3) {
        return Err(RuleError::InvalidFieldNumber(field_u64 as u32));
    }
    if !matches!(wt, WT_VARINT | WT_FIXED64 | WT_LEN | WT_FIXED32) {
        return Err(RuleError::InvalidWireType(wt));
    }
    Ok((field_u64 as u32, wt))
}

fn expect_wt(actual: u8, expected: u8) -> Result<(), RuleError> {
    if actual != expected {
        return Err(RuleError::InvalidWireType(actual));
    }
    Ok(())
}

fn check_singular_order(last: &mut u32, field: u32) -> Result<(), RuleError> {
    if field <= *last {
        return Err(RuleError::NonAscendingFieldNumber {
            prev: *last,
            got: field,
        });
    }
    *last = field;
    Ok(())
}

fn check_repeated_order(last: &mut u32, field: u32) -> Result<(), RuleError> {
    if field < *last {
        return Err(RuleError::NonAscendingFieldNumber {
            prev: *last,
            got: field,
        });
    }
    *last = field;
    Ok(())
}

fn read_len_slice<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], RuleError> {
    let len = read_varint_usize(cur)?;
    if cur.len() < len {
        return Err(RuleError::UnexpectedEof);
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head)
}

fn read_string(cur: &mut &[u8]) -> Result<String, RuleError> {
    let raw = read_len_slice(cur)?;
    let s = core::str::from_utf8(raw).map_err(|_| RuleError::InvalidUtf8)?;
    Ok(String::from(s))
}

fn read_bool(cur: &mut &[u8]) -> Result<bool, RuleError> {
    match read_varint_u64(cur)? {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(RuleError::InvalidBoolByte(other.min(255) as u8)),
    }
}

fn read_u32_varint(cur: &mut &[u8]) -> Result<u32, RuleError> {
    let v = read_varint_u64(cur)?;
    u32::try_from(v).map_err(|_| RuleError::NonCanonicalVarint)
}

fn read_i32_proto(cur: &mut &[u8]) -> Result<i32, RuleError> {
    let raw = read_varint_u64(cur)? as i64;
    i32::try_from(raw).map_err(|_| RuleError::NonCanonicalVarint)
}

fn read_fixed32(cur: &mut &[u8]) -> Result<u32, RuleError> {
    if cur.len() < 4 {
        return Err(RuleError::UnexpectedEof);
    }
    let arr: [u8; 4] = cur[..4].try_into().unwrap();
    *cur = &cur[4..];
    Ok(u32::from_le_bytes(arr))
}

fn read_fixed64(cur: &mut &[u8]) -> Result<u64, RuleError> {
    if cur.len() < 8 {
        return Err(RuleError::UnexpectedEof);
    }
    let arr: [u8; 8] = cur[..8].try_into().unwrap();
    *cur = &cur[8..];
    Ok(u64::from_le_bytes(arr))
}

fn read_usize_u64(cur: &mut &[u8]) -> Result<usize, RuleError> {
    let v = read_varint_u64(cur)?;
    usize::try_from(v).map_err(|_| RuleError::LengthOverflow)
}

// ---------------------------------------------------------------------------
// Core Primitives: TreeHash, MapKey, Scalar, ByteRange, IndexRange, FieldPath
// ---------------------------------------------------------------------------

fn encode_tree_hash(h: &TreeHash, out: &mut Vec<u8>) {
    write_uint32_implicit(1, u32::from(h.algorithm_id().as_u8()), out);
    write_bytes_field(2, h.as_bytes(), out);
}

fn decode_tree_hash(mut cur: &[u8]) -> Result<TreeHash, RuleError> {
    let mut last = 0u32;
    let mut alg_id: Option<u8> = None;
    let mut digest: Option<[u8; 32]> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                let raw = read_u32_varint(&mut cur)?;
                let b = u8::try_from(raw).map_err(|_| RuleError::InvalidAlgorithmId(0))?;
                let _ = AlgorithmId::from_u8(b)?;
                alg_id = Some(b);
            }
            2 => {
                expect_wt(wt, WT_LEN)?;
                let raw = read_len_slice(&mut cur)?;
                if raw.len() != 32 {
                    return Err(RuleError::InvalidDigestLength {
                        expected: 32,
                        got: raw.len(),
                    });
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(raw);
                digest = Some(arr);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    let alg = AlgorithmId::from_u8(alg_id.ok_or(RuleError::InvalidAlgorithmId(0))?)?;
    let bytes = digest.ok_or(RuleError::InvalidDigestLength {
        expected: 32,
        got: 0,
    })?;
    Ok(TreeHash::with_algorithm_id(alg, bytes))
}

fn encode_map_key(key: &MapKey, out: &mut Vec<u8>) {
    match key {
        MapKey::Bool(v) => {
            encode_tag(1, WT_VARINT, out);
            out.push(u8::from(*v));
        }
        MapKey::Int(v) => {
            encode_tag(2, WT_VARINT, out);
            write_varint(zigzag_encode_i64(*v), out);
        }
        MapKey::Uint(v) => {
            encode_tag(3, WT_VARINT, out);
            write_varint(*v, out);
        }
        MapKey::String(s) => {
            write_bytes_field(4, s.as_bytes(), out);
        }
    }
}

fn decode_map_key(mut cur: &[u8]) -> Result<MapKey, RuleError> {
    let mut key: Option<MapKey> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if key.is_some() {
            return Err(RuleError::NonUniformMapKeyType);
        }
        key = Some(match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                MapKey::Bool(read_bool(&mut cur)?)
            }
            2 => {
                expect_wt(wt, WT_VARINT)?;
                MapKey::Int(zigzag_decode_i64(read_varint_u64(&mut cur)?))
            }
            3 => {
                expect_wt(wt, WT_VARINT)?;
                MapKey::Uint(read_varint_u64(&mut cur)?)
            }
            4 => {
                expect_wt(wt, WT_LEN)?;
                MapKey::String(read_string(&mut cur)?)
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    key.ok_or(RuleError::InvalidMapKeyTag(0))
}

fn encode_scalar(scalar: Scalar, out: &mut Vec<u8>) {
    match scalar {
        Scalar::Bool(v) => {
            encode_tag(1, WT_VARINT, out);
            out.push(u8::from(v));
        }
        Scalar::Int32(v) => {
            encode_tag(2, WT_VARINT, out);
            write_varint(u64::from(zigzag_encode_i32(v)), out);
        }
        Scalar::Int64(v) => {
            encode_tag(3, WT_VARINT, out);
            write_varint(zigzag_encode_i64(v), out);
        }
        Scalar::Uint32(v) => {
            encode_tag(4, WT_VARINT, out);
            write_varint(u64::from(v), out);
        }
        Scalar::Uint64(v) => {
            encode_tag(5, WT_VARINT, out);
            write_varint(v, out);
        }
        Scalar::Float(v) => {
            encode_tag(6, WT_FIXED32, out);
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        Scalar::Double(v) => {
            encode_tag(7, WT_FIXED64, out);
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        Scalar::Enum(v) => {
            encode_tag(8, WT_VARINT, out);
            write_varint(u64::from(zigzag_encode_i32(v)), out);
        }
    }
}

fn decode_scalar(mut cur: &[u8]) -> Result<Scalar, RuleError> {
    let mut scalar: Option<Scalar> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if scalar.is_some() {
            return Err(RuleError::InvalidFieldKindTag(0));
        }
        scalar = Some(match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                Scalar::Bool(read_bool(&mut cur)?)
            }
            2 => {
                expect_wt(wt, WT_VARINT)?;
                Scalar::Int32(zigzag_decode_i32(read_u32_varint(&mut cur)?))
            }
            3 => {
                expect_wt(wt, WT_VARINT)?;
                Scalar::Int64(zigzag_decode_i64(read_varint_u64(&mut cur)?))
            }
            4 => {
                expect_wt(wt, WT_VARINT)?;
                Scalar::Uint32(read_u32_varint(&mut cur)?)
            }
            5 => {
                expect_wt(wt, WT_VARINT)?;
                Scalar::Uint64(read_varint_u64(&mut cur)?)
            }
            6 => {
                expect_wt(wt, WT_FIXED32)?;
                Scalar::Float(f32::from_bits(read_fixed32(&mut cur)?))
            }
            7 => {
                expect_wt(wt, WT_FIXED64)?;
                Scalar::Double(f64::from_bits(read_fixed64(&mut cur)?))
            }
            8 => {
                expect_wt(wt, WT_VARINT)?;
                Scalar::Enum(zigzag_decode_i32(read_u32_varint(&mut cur)?))
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    scalar.ok_or(RuleError::InvalidFieldKindTag(0))
}

fn encode_byte_range(r: ByteRange, out: &mut Vec<u8>) {
    // Matches `proto/protoarc/path.proto`: `start` has IMPLICIT presence, `end` has EXPLICIT presence.
    write_uint64_implicit(1, r.start, out);
    if let Some(end) = r.end {
        encode_tag(2, WT_VARINT, out);
        write_varint(end, out);
    }
}

fn decode_byte_range(mut cur: &[u8]) -> Result<ByteRange, RuleError> {
    let mut last = 0u32;
    let mut start = 0u64;
    let mut end: Option<u64> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                start = read_varint_u64(&mut cur)?;
            }
            2 => {
                expect_wt(wt, WT_VARINT)?;
                end = Some(read_varint_u64(&mut cur)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(ByteRange { start, end })
}

fn encode_index_range(r: IndexRange, out: &mut Vec<u8>) {
    // Matches `proto/protoarc/path.proto`: `start`/`end` explicit int64, `inclusive` implicit bool.
    if let Some(s) = r.start {
        encode_tag(1, WT_VARINT, out);
        write_varint(s as u64, out);
    }
    if let Some(e) = r.end {
        encode_tag(2, WT_VARINT, out);
        write_varint(e as u64, out);
    }
    write_bool_implicit(3, r.inclusive, out);
}

fn decode_index_range(mut cur: &[u8]) -> Result<IndexRange, RuleError> {
    let mut last = 0u32;
    let mut start: Option<i64> = None;
    let mut end: Option<i64> = None;
    let mut inclusive = false;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                start = Some(read_varint_u64(&mut cur)? as i64);
            }
            2 => {
                expect_wt(wt, WT_VARINT)?;
                end = Some(read_varint_u64(&mut cur)? as i64);
            }
            3 => {
                expect_wt(wt, WT_VARINT)?;
                inclusive = read_bool(&mut cur)?;
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(IndexRange {
        start,
        end,
        inclusive,
    })
}

fn encode_path_step(step: &PathStep, out: &mut Vec<u8>) {
    // Matches `proto/protoarc/path.proto::FieldPathElement` (explicit presence int32 field_number = 1).
    encode_tag(1, WT_VARINT, out);
    write_varint(i64::from(step.field_number as i32) as u64, out);
    if let Some(sub) = &step.subscript {
        match sub {
            Subscript::Index(i) => {
                encode_tag(6, WT_VARINT, out);
                write_varint(*i as u64, out);
            }
            Subscript::Key(MapKey::Bool(v)) => {
                encode_tag(7, WT_VARINT, out);
                out.push(u8::from(*v));
            }
            Subscript::Key(MapKey::Int(v)) => {
                encode_tag(8, WT_VARINT, out);
                write_varint(*v as u64, out);
            }
            Subscript::Key(MapKey::Uint(v)) => {
                encode_tag(9, WT_VARINT, out);
                write_varint(*v, out);
            }
            Subscript::Key(MapKey::String(s)) => {
                write_bytes_field(10, s.as_bytes(), out);
            }
            Subscript::Wildcard => {
                write_bytes_field(11, &[], out);
            }
            Subscript::Range(r) => {
                write_submessage(12, |b| encode_index_range(*r, b), out);
            }
        }
    }
    if let Some(br) = step.byte_range {
        write_submessage(13, |b| encode_byte_range(br, b), out);
    }
}

fn decode_path_step(mut cur: &[u8]) -> Result<PathStep, RuleError> {
    let mut last = 0u32;
    let mut field_number: Option<u32> = None;
    let mut subscript: Option<Subscript> = None;
    let mut byte_range: Option<ByteRange> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                let n = read_i32_proto(&mut cur)?;
                if n <= 0 {
                    return Err(RuleError::InvalidFieldNumber(0));
                }
                field_number = Some(n as u32);
            }
            6..=12 => {
                if subscript.is_some() {
                    return Err(RuleError::InvalidFieldNumber(field));
                }
                subscript = Some(match field {
                    6 => {
                        expect_wt(wt, WT_VARINT)?;
                        Subscript::Index(read_usize_u64(&mut cur)?)
                    }
                    7 => {
                        expect_wt(wt, WT_VARINT)?;
                        Subscript::Key(MapKey::Bool(read_bool(&mut cur)?))
                    }
                    8 => {
                        expect_wt(wt, WT_VARINT)?;
                        Subscript::Key(MapKey::Int(read_varint_u64(&mut cur)? as i64))
                    }
                    9 => {
                        expect_wt(wt, WT_VARINT)?;
                        Subscript::Key(MapKey::Uint(read_varint_u64(&mut cur)?))
                    }
                    10 => {
                        expect_wt(wt, WT_LEN)?;
                        Subscript::Key(MapKey::String(read_string(&mut cur)?))
                    }
                    11 => {
                        expect_wt(wt, WT_LEN)?;
                        let raw = read_len_slice(&mut cur)?;
                        if !raw.is_empty() {
                            return Err(RuleError::TrailingBytes);
                        }
                        Subscript::Wildcard
                    }
                    12 => {
                        expect_wt(wt, WT_LEN)?;
                        Subscript::Range(decode_index_range(read_len_slice(&mut cur)?)?)
                    }
                    _ => unreachable!(),
                });
            }
            13 => {
                expect_wt(wt, WT_LEN)?;
                byte_range = Some(decode_byte_range(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    let field_number = field_number.ok_or(RuleError::InvalidFieldNumber(0))?;
    Ok(PathStep {
        field_number,
        subscript,
        byte_range,
    })
}

fn encode_field_path(path: &FieldPath, out: &mut Vec<u8>) {
    for step in path.steps() {
        write_submessage(1, |b| encode_path_step(step, b), out);
    }
}

fn decode_field_path(mut cur: &[u8]) -> Result<FieldPath, RuleError> {
    let mut steps = Vec::new();
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_repeated_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_LEN)?;
                steps.push(decode_path_step(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(FieldPath::new(steps))
}

// ---------------------------------------------------------------------------
// ProofValue & Supporting Structures
// ---------------------------------------------------------------------------

fn encode_map_entries(
    entries: &BTreeMap<MapKey, ProofValue<TreeHash>>,
    field: u32,
    out: &mut Vec<u8>,
) {
    for (k, v) in entries {
        write_submessage(
            field,
            |b| {
                write_submessage(1, |kb| encode_map_key(k, kb), b);
                write_submessage(2, |vb| encode_proof_value(v, vb), b);
            },
            out,
        );
    }
}

fn decode_map_entry(
    mut cur: &[u8],
    depth: usize,
) -> Result<(MapKey, ProofValue<TreeHash>), RuleError> {
    let mut last = 0u32;
    let mut key: Option<MapKey> = None;
    let mut value: Option<ProofValue<TreeHash>> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_LEN)?;
                key = Some(decode_map_key(read_len_slice(&mut cur)?)?);
            }
            2 => {
                expect_wt(wt, WT_LEN)?;
                value = Some(decode_proof_value(read_len_slice(&mut cur)?, depth)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok((
        key.ok_or(RuleError::InvalidMapKeyTag(0))?,
        value.ok_or(RuleError::InvalidFieldKindTag(0))?,
    ))
}

fn insert_ordered_map_entry(
    map: &mut BTreeMap<MapKey, ProofValue<TreeHash>>,
    prev_key: &mut Option<MapKey>,
    key: MapKey,
    val: ProofValue<TreeHash>,
) -> Result<(), RuleError> {
    if let Some(prev) = prev_key {
        if prev.as_ref().discriminant_rank() != key.as_ref().discriminant_rank() {
            return Err(RuleError::NonUniformMapKeyType);
        }
        if key <= *prev {
            return Err(RuleError::NonAscendingMapKey);
        }
    }
    *prev_key = Some(key.clone());
    map.insert(key, val);
    Ok(())
}

fn encode_field_entries(
    entries: &BTreeMap<u32, ProofValue<TreeHash>>,
    field: u32,
    out: &mut Vec<u8>,
) {
    for (&num, val) in entries {
        write_submessage(
            field,
            |b| {
                write_uint32_implicit(1, num, b);
                write_submessage(2, |vb| encode_proof_value(val, vb), b);
            },
            out,
        );
    }
}

fn decode_field_entry(
    mut cur: &[u8],
    depth: usize,
) -> Result<(u32, ProofValue<TreeHash>), RuleError> {
    let mut last = 0u32;
    let mut num = 0u32;
    let mut val: Option<ProofValue<TreeHash>> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                num = read_u32_varint(&mut cur)?;
            }
            2 => {
                expect_wt(wt, WT_LEN)?;
                val = Some(decode_proof_value(read_len_slice(&mut cur)?, depth)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    if num == 0 {
        return Err(RuleError::InvalidFieldNumber(0));
    }
    Ok((num, val.ok_or(RuleError::InvalidFieldKindTag(0))?))
}

fn insert_ordered_field_entry(
    map: &mut BTreeMap<u32, ProofValue<TreeHash>>,
    prev_num: &mut u32,
    num: u32,
    val: ProofValue<TreeHash>,
) -> Result<(), RuleError> {
    if num <= *prev_num {
        return Err(RuleError::NonAscendingFieldNumber {
            prev: *prev_num,
            got: num,
        });
    }
    *prev_num = num;
    map.insert(num, val);
    Ok(())
}

fn encode_collection_ref(len: usize, digest: &TreeHash, out: &mut Vec<u8>) {
    write_uint64_implicit(1, len as u64, out);
    write_submessage(2, |b| encode_tree_hash(digest, b), out);
}

fn decode_collection_ref(mut cur: &[u8]) -> Result<(usize, TreeHash), RuleError> {
    let mut last = 0u32;
    let mut len = 0usize;
    let mut digest: Option<TreeHash> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                len = read_usize_u64(&mut cur)?;
            }
            2 => {
                expect_wt(wt, WT_LEN)?;
                digest = Some(decode_tree_hash(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok((
        len,
        digest.ok_or(RuleError::InvalidDigestLength {
            expected: 32,
            got: 0,
        })?,
    ))
}

fn encode_proof_value(val: &ProofValue<TreeHash>, out: &mut Vec<u8>) {
    match val {
        ProofValue::Scalar(s) => write_submessage(1, |b| encode_scalar(*s, b), out),
        ProofValue::BytesInline(bytes) => write_bytes_field(2, bytes, out),
        ProofValue::StringInline(s) => write_bytes_field(3, s.as_bytes(), out),
        ProofValue::MessageDigest(d) => write_submessage(4, |b| encode_tree_hash(d, b), out),
        ProofValue::Stub { kind, digest } => write_submessage(
            5,
            |b| {
                write_uint32_implicit(1, u32::from(*kind as u8), b);
                write_submessage(2, |db| encode_tree_hash(digest, db), b);
            },
            out,
        ),
        ProofValue::Repeated(items) => write_submessage(
            6,
            |b| {
                for item in items {
                    write_submessage(1, |ib| encode_proof_value(item, ib), b);
                }
            },
            out,
        ),
        ProofValue::Map(entries) => write_submessage(7, |b| encode_map_entries(entries, 1, b), out),
        ProofValue::Collection { len, digest } => {
            write_submessage(8, |b| encode_collection_ref(*len, digest, b), out)
        }
        ProofValue::MapCollection { len, digest } => {
            write_submessage(9, |b| encode_collection_ref(*len, digest, b), out)
        }
    }
}

fn decode_proof_value(mut cur: &[u8], depth: usize) -> Result<ProofValue<TreeHash>, RuleError> {
    if depth > DEFAULT_MAX_DECODE_DEPTH {
        return Err(RuleError::MaxDepthExceeded(DEFAULT_MAX_DECODE_DEPTH));
    }
    let mut value: Option<ProofValue<TreeHash>> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if value.is_some() {
            return Err(RuleError::InvalidFieldKindTag(0));
        }
        expect_wt(wt, WT_LEN)?;
        let raw = read_len_slice(&mut cur)?;
        value = Some(match field {
            1 => ProofValue::Scalar(decode_scalar(raw)?),
            2 => ProofValue::BytesInline(raw.to_vec()),
            3 => {
                let s = core::str::from_utf8(raw).map_err(|_| RuleError::InvalidUtf8)?;
                ProofValue::StringInline(String::from(s))
            }
            4 => ProofValue::MessageDigest(decode_tree_hash(raw)?),
            5 => {
                let mut sc = raw;
                let mut slast = 0u32;
                let mut kind_byte = 0u8;
                let mut digest: Option<TreeHash> = None;
                while !sc.is_empty() {
                    let (sf, swt) = read_tag(&mut sc)?;
                    check_singular_order(&mut slast, sf)?;
                    match sf {
                        1 => {
                            expect_wt(swt, WT_VARINT)?;
                            let k = read_u32_varint(&mut sc)?;
                            kind_byte =
                                u8::try_from(k).map_err(|_| RuleError::InvalidFieldKindTag(0))?;
                        }
                        2 => {
                            expect_wt(swt, WT_LEN)?;
                            digest = Some(decode_tree_hash(read_len_slice(&mut sc)?)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                ProofValue::Stub {
                    kind: FieldKindTag::from_u8(kind_byte)?,
                    digest: digest.ok_or(RuleError::InvalidDigestLength {
                        expected: 32,
                        got: 0,
                    })?,
                }
            }
            6 => {
                let mut rc = raw;
                let mut rlast = 0u32;
                let mut items = Vec::new();
                while !rc.is_empty() {
                    let (rf, rwt) = read_tag(&mut rc)?;
                    check_repeated_order(&mut rlast, rf)?;
                    match rf {
                        1 => {
                            expect_wt(rwt, WT_LEN)?;
                            items.push(decode_proof_value(read_len_slice(&mut rc)?, depth + 1)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                ProofValue::Repeated(items)
            }
            7 => {
                let mut mc = raw;
                let mut mlast = 0u32;
                let mut map = BTreeMap::new();
                let mut prev_key = None;
                while !mc.is_empty() {
                    let (mf, mwt) = read_tag(&mut mc)?;
                    check_repeated_order(&mut mlast, mf)?;
                    match mf {
                        1 => {
                            expect_wt(mwt, WT_LEN)?;
                            let (k, v) = decode_map_entry(read_len_slice(&mut mc)?, depth + 1)?;
                            insert_ordered_map_entry(&mut map, &mut prev_key, k, v)?;
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                ProofValue::Map(map)
            }
            8 => {
                let (len, digest) = decode_collection_ref(raw)?;
                ProofValue::Collection { len, digest }
            }
            9 => {
                let (len, digest) = decode_collection_ref(raw)?;
                ProofValue::MapCollection { len, digest }
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    value.ok_or(RuleError::InvalidFieldKindTag(0))
}

fn encode_unknown_field(u: &UnknownField, out: &mut Vec<u8>) {
    write_uint32_implicit(1, u.field_number, out);
    write_uint32_implicit(2, u32::from(u.wire_type as u8), out);
    write_bytes_implicit(3, &u.raw_bytes, out);
}

fn decode_unknown_field(mut cur: &[u8]) -> Result<UnknownField, RuleError> {
    let mut last = 0u32;
    let mut field_number = 0u32;
    let mut wire_type = 0u8;
    let mut raw_bytes = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                field_number = read_u32_varint(&mut cur)?;
            }
            2 => {
                expect_wt(wt, WT_VARINT)?;
                let v = read_u32_varint(&mut cur)?;
                wire_type = u8::try_from(v).map_err(|_| RuleError::InvalidWireType(255))?;
            }
            3 => {
                expect_wt(wt, WT_LEN)?;
                raw_bytes = read_len_slice(&mut cur)?.to_vec();
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    if field_number == 0 {
        return Err(RuleError::InvalidFieldNumber(0));
    }
    let wire_type = WireType::from_u8(wire_type).ok_or(RuleError::InvalidWireType(wire_type))?;
    Ok(UnknownField {
        field_number,
        wire_type,
        raw_bytes,
    })
}

fn encode_collection_level(lvl: &CollectionLevel<TreeHash>, out: &mut Vec<u8>) {
    for d in &lvl.left {
        write_submessage(1, |b| encode_tree_hash(d, b), out);
    }
    for d in &lvl.right {
        write_submessage(2, |b| encode_tree_hash(d, b), out);
    }
}

fn decode_collection_level(mut cur: &[u8]) -> Result<CollectionLevel<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut left = Vec::new();
    let mut right = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_repeated_order(&mut last, field)?;
        expect_wt(wt, WT_LEN)?;
        match field {
            1 => left.push(decode_tree_hash(read_len_slice(&mut cur)?)?),
            2 => right.push(decode_tree_hash(read_len_slice(&mut cur)?)?),
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(CollectionLevel { left, right })
}

fn encode_collection_path(cp: &CollectionPath<TreeHash>, out: &mut Vec<u8>) {
    write_uint32_implicit(1, u32::from(cp.kind as u8), out);
    write_uint64_implicit(2, cp.len as u64, out);
    for v in &cp.chunk_before {
        write_submessage(3, |b| encode_proof_value(v, b), out);
    }
    for v in &cp.chunk_after {
        write_submessage(4, |b| encode_proof_value(v, b), out);
    }
    for lvl in &cp.levels {
        write_submessage(5, |b| encode_collection_level(lvl, b), out);
    }
}

fn decode_collection_path(mut cur: &[u8]) -> Result<CollectionPath<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut kind_byte = 0u8;
    let mut len = 0usize;
    let mut chunk_before = Vec::new();
    let mut chunk_after = Vec::new();
    let mut levels = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        match field {
            1 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_VARINT)?;
                let v = read_u32_varint(&mut cur)?;
                kind_byte = u8::try_from(v).map_err(|_| RuleError::InvalidCollectionShape)?;
            }
            2 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_VARINT)?;
                len = read_usize_u64(&mut cur)?;
            }
            3 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                chunk_before.push(decode_proof_value(read_len_slice(&mut cur)?, 1)?);
            }
            4 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                chunk_after.push(decode_proof_value(read_len_slice(&mut cur)?, 1)?);
            }
            5 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                levels.push(decode_collection_level(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(CollectionPath {
        kind: LeafKind::from_u8(kind_byte)?,
        len,
        chunk_before,
        chunk_after,
        levels,
    })
}

fn encode_keyed_map_step(step: &KeyedMapStep<TreeHash>, out: &mut Vec<u8>) {
    write_uint32_implicit(1, u32::from(step.nibble), out);
    encode_field_entries(&step.sibling_slots, 2, out);
}

fn decode_keyed_map_step(mut cur: &[u8]) -> Result<KeyedMapStep<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut nibble = 0u8;
    let mut sibling_slots = BTreeMap::new();
    let mut prev_slot = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        match field {
            1 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_VARINT)?;
                let v = read_u32_varint(&mut cur)?;
                if v >= 16 {
                    return Err(RuleError::InvalidCollectionShape);
                }
                nibble = v as u8;
            }
            2 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                let (num, val) = decode_field_entry(read_len_slice(&mut cur)?, 1)?;
                insert_ordered_field_entry(&mut sibling_slots, &mut prev_slot, num, val)?;
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(KeyedMapStep {
        nibble,
        sibling_slots,
    })
}

fn encode_keyed_map_path(kp: &KeyedMapPath<TreeHash>, out: &mut Vec<u8>) {
    write_uint64_implicit(1, kp.len as u64, out);
    encode_map_entries(&kp.sibling_entries, 2, out);
    for s in &kp.steps {
        write_submessage(3, |b| encode_keyed_map_step(s, b), out);
    }
}

fn decode_keyed_map_path(mut cur: &[u8]) -> Result<KeyedMapPath<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut len = 0usize;
    let mut sibling_entries = BTreeMap::new();
    let mut prev_key = None;
    let mut steps = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        match field {
            1 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_VARINT)?;
                len = read_usize_u64(&mut cur)?;
            }
            2 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                let (k, v) = decode_map_entry(read_len_slice(&mut cur)?, 1)?;
                insert_ordered_map_entry(&mut sibling_entries, &mut prev_key, k, v)?;
            }
            3 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                steps.push(decode_keyed_map_step(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(KeyedMapPath {
        len,
        sibling_entries,
        steps,
    })
}

fn encode_collection_siblings(sib: &CollectionSiblings<TreeHash>, out: &mut Vec<u8>) {
    match sib {
        CollectionSiblings::None => {}
        CollectionSiblings::Repeated { prefix, suffix } => write_submessage(
            1,
            |b| {
                for v in prefix {
                    write_submessage(1, |vb| encode_proof_value(v, vb), b);
                }
                for v in suffix {
                    write_submessage(2, |vb| encode_proof_value(v, vb), b);
                }
            },
            out,
        ),
        CollectionSiblings::Map { entries } => {
            write_submessage(2, |b| encode_map_entries(entries, 1, b), out)
        }
        CollectionSiblings::Collection(cp) => {
            write_submessage(3, |b| encode_collection_path(cp, b), out)
        }
        CollectionSiblings::MapEntries { before, after } => write_submessage(
            4,
            |b| {
                for d in before {
                    write_submessage(1, |db| encode_tree_hash(d, db), b);
                }
                for d in after {
                    write_submessage(2, |db| encode_tree_hash(d, db), b);
                }
            },
            out,
        ),
        CollectionSiblings::MapCollection(kp) => {
            write_submessage(5, |b| encode_keyed_map_path(kp, b), out)
        }
    }
}

fn decode_collection_siblings(mut cur: &[u8]) -> Result<CollectionSiblings<TreeHash>, RuleError> {
    let mut sib: Option<CollectionSiblings<TreeHash>> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if sib.is_some() {
            return Err(RuleError::InvalidCollectionShape);
        }
        expect_wt(wt, WT_LEN)?;
        let raw = read_len_slice(&mut cur)?;
        sib = Some(match field {
            1 => {
                let mut rc = raw;
                let mut rlast = 0u32;
                let mut prefix = Vec::new();
                let mut suffix = Vec::new();
                while !rc.is_empty() {
                    let (rf, rwt) = read_tag(&mut rc)?;
                    check_repeated_order(&mut rlast, rf)?;
                    expect_wt(rwt, WT_LEN)?;
                    match rf {
                        1 => prefix.push(decode_proof_value(read_len_slice(&mut rc)?, 1)?),
                        2 => suffix.push(decode_proof_value(read_len_slice(&mut rc)?, 1)?),
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                CollectionSiblings::Repeated { prefix, suffix }
            }
            2 => {
                let mut mc = raw;
                let mut mlast = 0u32;
                let mut entries = BTreeMap::new();
                let mut prev_key = None;
                while !mc.is_empty() {
                    let (mf, mwt) = read_tag(&mut mc)?;
                    check_repeated_order(&mut mlast, mf)?;
                    match mf {
                        1 => {
                            expect_wt(mwt, WT_LEN)?;
                            let (k, v) = decode_map_entry(read_len_slice(&mut mc)?, 1)?;
                            insert_ordered_map_entry(&mut entries, &mut prev_key, k, v)?;
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                CollectionSiblings::Map { entries }
            }
            3 => CollectionSiblings::Collection(decode_collection_path(raw)?),
            4 => {
                let mut ec = raw;
                let mut elast = 0u32;
                let mut before = Vec::new();
                let mut after = Vec::new();
                while !ec.is_empty() {
                    let (ef, ewt) = read_tag(&mut ec)?;
                    check_repeated_order(&mut elast, ef)?;
                    expect_wt(ewt, WT_LEN)?;
                    match ef {
                        1 => before.push(decode_tree_hash(read_len_slice(&mut ec)?)?),
                        2 => after.push(decode_tree_hash(read_len_slice(&mut ec)?)?),
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                CollectionSiblings::MapEntries { before, after }
            }
            5 => CollectionSiblings::MapCollection(decode_keyed_map_path(raw)?),
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    Ok(sib.unwrap_or(CollectionSiblings::None))
}

fn encode_proof_step(step: &ProofStep<TreeHash>, out: &mut Vec<u8>) {
    write_uint32_implicit(1, u32::from(step.kind as u8), out);
    write_submessage(2, |b| encode_path_step(&step.step, b), out);
    encode_field_entries(&step.sibling_fields, 3, out);
    if !matches!(step.collection_siblings, CollectionSiblings::None) {
        write_submessage(
            4,
            |b| encode_collection_siblings(&step.collection_siblings, b),
            out,
        );
    }
    for u in &step.unknown {
        write_submessage(5, |b| encode_unknown_field(u, b), out);
    }
}

fn decode_proof_step(mut cur: &[u8]) -> Result<ProofStep<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut kind = NodeKind::Message;
    let mut step: Option<PathStep> = None;
    let mut sibling_fields = BTreeMap::new();
    let mut prev_field = 0u32;
    let mut collection_siblings = CollectionSiblings::None;
    let mut unknown = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        match field {
            1 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_VARINT)?;
                let k = read_u32_varint(&mut cur)?;
                let b = u8::try_from(k).map_err(|_| RuleError::InvalidNodeKind(255))?;
                kind = NodeKind::from_u8(b).ok_or(RuleError::InvalidNodeKind(b))?;
            }
            2 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                step = Some(decode_path_step(read_len_slice(&mut cur)?)?);
            }
            3 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                let (num, val) = decode_field_entry(read_len_slice(&mut cur)?, 1)?;
                insert_ordered_field_entry(&mut sibling_fields, &mut prev_field, num, val)?;
            }
            4 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                collection_siblings = decode_collection_siblings(read_len_slice(&mut cur)?)?;
            }
            5 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                unknown.push(decode_unknown_field(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(ProofStep {
        kind,
        step: step.ok_or(RuleError::InvalidFieldNumber(0))?,
        sibling_fields,
        collection_siblings,
        unknown,
    })
}

// ---------------------------------------------------------------------------
// Top-Level Proof Encoders & Decoders
// ---------------------------------------------------------------------------

fn encode_field_proof_into(proof: &FieldProof<TreeHash>, out: &mut Vec<u8>) {
    write_submessage(1, |b| encode_field_path(&proof.path, b), out);
    write_submessage(2, |b| encode_proof_value(&proof.value, b), out);
    for s in &proof.steps {
        write_submessage(3, |b| encode_proof_step(s, b), out);
    }
}

fn decode_field_proof_slice(mut cur: &[u8]) -> Result<FieldProof<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut path: Option<FieldPath> = None;
    let mut value: Option<ProofValue<TreeHash>> = None;
    let mut steps = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        match field {
            1 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                path = Some(decode_field_path(read_len_slice(&mut cur)?)?);
            }
            2 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                value = Some(decode_proof_value(read_len_slice(&mut cur)?, 0)?);
            }
            3 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                steps.push(decode_proof_step(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(FieldProof {
        path: path.unwrap_or_else(|| FieldPath::new(Vec::new())),
        value: value.ok_or(RuleError::InvalidFieldKindTag(0))?,
        steps,
    })
}

fn encode_chunk_level_siblings(lvl: &ChunkLevelSiblings<TreeHash>, out: &mut Vec<u8>) {
    for d in &lvl.left {
        write_submessage(1, |b| encode_tree_hash(d, b), out);
    }
    for d in &lvl.right {
        write_submessage(2, |b| encode_tree_hash(d, b), out);
    }
}

fn decode_chunk_level_siblings(mut cur: &[u8]) -> Result<ChunkLevelSiblings<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut left = Vec::new();
    let mut right = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_repeated_order(&mut last, field)?;
        expect_wt(wt, WT_LEN)?;
        match field {
            1 => left.push(decode_tree_hash(read_len_slice(&mut cur)?)?),
            2 => right.push(decode_tree_hash(read_len_slice(&mut cur)?)?),
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(ChunkLevelSiblings { left, right })
}

fn encode_byte_range_proof_into(proof: &ByteRangeProof<TreeHash>, out: &mut Vec<u8>) {
    write_bool_implicit(1, proof.is_string, out);
    write_uint64_implicit(2, proof.total_len, out);
    write_submessage(3, |b| encode_byte_range(proof.requested, b), out);
    write_submessage(4, |b| encode_byte_range(proof.opened, b), out);
    write_bool_implicit(5, proof.inline, out);
    for c in &proof.chunks {
        write_bytes_field(6, c, out);
    }
    for lvl in &proof.levels {
        write_submessage(7, |b| encode_chunk_level_siblings(lvl, b), out);
    }
}

fn decode_byte_range_proof_slice(mut cur: &[u8]) -> Result<ByteRangeProof<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut is_string = false;
    let mut total_len = 0u64;
    let mut requested = ByteRange::default();
    let mut opened = ByteRange::default();
    let mut inline = false;
    let mut chunks = Vec::new();
    let mut levels = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        match field {
            1 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_VARINT)?;
                is_string = read_bool(&mut cur)?;
            }
            2 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_VARINT)?;
                total_len = read_varint_u64(&mut cur)?;
            }
            3 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                requested = decode_byte_range(read_len_slice(&mut cur)?)?;
            }
            4 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                opened = decode_byte_range(read_len_slice(&mut cur)?)?;
            }
            5 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_VARINT)?;
                inline = read_bool(&mut cur)?;
            }
            6 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                chunks.push(read_len_slice(&mut cur)?.to_vec());
            }
            7 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                levels.push(decode_chunk_level_siblings(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(ByteRangeProof {
        is_string,
        total_len,
        requested,
        opened,
        inline,
        chunks,
        levels,
    })
}

fn encode_field_byte_range_proof_into(proof: &FieldByteRangeProof<TreeHash>, out: &mut Vec<u8>) {
    write_submessage(1, |b| encode_field_proof_into(&proof.field_proof, b), out);
    write_submessage(
        2,
        |b| encode_byte_range_proof_into(&proof.range_proof, b),
        out,
    );
}

fn decode_field_byte_range_proof_slice(
    mut cur: &[u8],
) -> Result<FieldByteRangeProof<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut field_proof: Option<FieldProof<TreeHash>> = None;
    let mut range_proof: Option<ByteRangeProof<TreeHash>> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        expect_wt(wt, WT_LEN)?;
        match field {
            1 => field_proof = Some(decode_field_proof_slice(read_len_slice(&mut cur)?)?),
            2 => range_proof = Some(decode_byte_range_proof_slice(read_len_slice(&mut cur)?)?),
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(FieldByteRangeProof {
        field_proof: field_proof.ok_or(RuleError::UnexpectedEof)?,
        range_proof: range_proof.ok_or(RuleError::UnexpectedEof)?,
    })
}

fn encode_collection_proof_into(proof: &CollectionProof<TreeHash>, out: &mut Vec<u8>) {
    write_uint64_implicit(1, proof.len as u64, out);
    write_submessage(2, |b| encode_tree_hash(&proof.root_hash, b), out);
    write_submessage(3, |b| encode_field_proof_into(&proof.proof, b), out);
}

fn decode_collection_proof_slice(mut cur: &[u8]) -> Result<CollectionProof<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut len = 0usize;
    let mut root_hash: Option<TreeHash> = None;
    let mut proof: Option<FieldProof<TreeHash>> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                len = read_usize_u64(&mut cur)?;
            }
            2 => {
                expect_wt(wt, WT_LEN)?;
                root_hash = Some(decode_tree_hash(read_len_slice(&mut cur)?)?);
            }
            3 => {
                expect_wt(wt, WT_LEN)?;
                proof = Some(decode_field_proof_slice(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(CollectionProof {
        len,
        root_hash: root_hash.ok_or(RuleError::InvalidDigestLength {
            expected: 32,
            got: 0,
        })?,
        proof: proof.ok_or(RuleError::UnexpectedEof)?,
    })
}

fn encode_keyed_map_inclusion_into(proof: &KeyedMapInclusionProof<TreeHash>, out: &mut Vec<u8>) {
    write_submessage(1, |b| encode_map_key(&proof.key, b), out);
    write_submessage(2, |b| encode_proof_value(&proof.value, b), out);
    encode_map_entries(&proof.sibling_entries, 3, out);
    for s in &proof.steps {
        write_submessage(4, |b| encode_keyed_map_step(s, b), out);
    }
    write_uint64_implicit(5, proof.len as u64, out);
    write_submessage(6, |b| encode_tree_hash(&proof.inner_root, b), out);
}

fn decode_keyed_map_inclusion_slice(
    mut cur: &[u8],
) -> Result<KeyedMapInclusionProof<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut key: Option<MapKey> = None;
    let mut value: Option<ProofValue<TreeHash>> = None;
    let mut sibling_entries = BTreeMap::new();
    let mut prev_key = None;
    let mut steps = Vec::new();
    let mut len = 0usize;
    let mut inner_root: Option<TreeHash> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        match field {
            1 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                key = Some(decode_map_key(read_len_slice(&mut cur)?)?);
            }
            2 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                value = Some(decode_proof_value(read_len_slice(&mut cur)?, 0)?);
            }
            3 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                let (k, v) = decode_map_entry(read_len_slice(&mut cur)?, 1)?;
                insert_ordered_map_entry(&mut sibling_entries, &mut prev_key, k, v)?;
            }
            4 => {
                check_repeated_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                steps.push(decode_keyed_map_step(read_len_slice(&mut cur)?)?);
            }
            5 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_VARINT)?;
                len = read_usize_u64(&mut cur)?;
            }
            6 => {
                check_singular_order(&mut last, field)?;
                expect_wt(wt, WT_LEN)?;
                inner_root = Some(decode_tree_hash(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(KeyedMapInclusionProof {
        key: key.ok_or(RuleError::InvalidMapKeyTag(0))?,
        value: value.ok_or(RuleError::InvalidFieldKindTag(0))?,
        sibling_entries,
        steps,
        len,
        inner_root: inner_root.ok_or(RuleError::InvalidDigestLength {
            expected: 32,
            got: 0,
        })?,
    })
}

fn encode_keyed_map_absence_into(proof: &KeyedMapAbsenceProof<TreeHash>, out: &mut Vec<u8>) {
    match proof {
        KeyedMapAbsenceProof::Empty => write_bytes_field(1, &[], out),
        KeyedMapAbsenceProof::EmptySlot {
            key,
            steps,
            len,
            inner_root,
        } => write_submessage(
            2,
            |b| {
                write_submessage(1, |kb| encode_map_key(key, kb), b);
                for s in steps {
                    write_submessage(2, |sb| encode_keyed_map_step(s, sb), b);
                }
                write_uint64_implicit(3, *len as u64, b);
                write_submessage(4, |rb| encode_tree_hash(inner_root, rb), b);
            },
            out,
        ),
        KeyedMapAbsenceProof::LeafMismatch {
            key,
            leaf_entries,
            steps,
            len,
            inner_root,
        } => write_submessage(
            3,
            |b| {
                write_submessage(1, |kb| encode_map_key(key, kb), b);
                encode_map_entries(leaf_entries, 2, b);
                for s in steps {
                    write_submessage(3, |sb| encode_keyed_map_step(s, sb), b);
                }
                write_uint64_implicit(4, *len as u64, b);
                write_submessage(5, |rb| encode_tree_hash(inner_root, rb), b);
            },
            out,
        ),
    }
}

fn decode_keyed_map_absence_slice(
    mut cur: &[u8],
) -> Result<KeyedMapAbsenceProof<TreeHash>, RuleError> {
    let mut out: Option<KeyedMapAbsenceProof<TreeHash>> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if out.is_some() {
            return Err(RuleError::InvalidCollectionShape);
        }
        expect_wt(wt, WT_LEN)?;
        let raw = read_len_slice(&mut cur)?;
        out = Some(match field {
            1 => {
                if !raw.is_empty() {
                    return Err(RuleError::TrailingBytes);
                }
                KeyedMapAbsenceProof::Empty
            }
            2 => {
                let mut sc = raw;
                let mut slast = 0u32;
                let mut key: Option<MapKey> = None;
                let mut steps = Vec::new();
                let mut len = 0usize;
                let mut inner_root: Option<TreeHash> = None;
                while !sc.is_empty() {
                    let (sf, swt) = read_tag(&mut sc)?;
                    match sf {
                        1 => {
                            check_singular_order(&mut slast, sf)?;
                            expect_wt(swt, WT_LEN)?;
                            key = Some(decode_map_key(read_len_slice(&mut sc)?)?);
                        }
                        2 => {
                            check_repeated_order(&mut slast, sf)?;
                            expect_wt(swt, WT_LEN)?;
                            steps.push(decode_keyed_map_step(read_len_slice(&mut sc)?)?);
                        }
                        3 => {
                            check_singular_order(&mut slast, sf)?;
                            expect_wt(swt, WT_VARINT)?;
                            len = read_usize_u64(&mut sc)?;
                        }
                        4 => {
                            check_singular_order(&mut slast, sf)?;
                            expect_wt(swt, WT_LEN)?;
                            inner_root = Some(decode_tree_hash(read_len_slice(&mut sc)?)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                KeyedMapAbsenceProof::EmptySlot {
                    key: key.ok_or(RuleError::InvalidMapKeyTag(0))?,
                    steps,
                    len,
                    inner_root: inner_root.ok_or(RuleError::InvalidDigestLength {
                        expected: 32,
                        got: 0,
                    })?,
                }
            }
            3 => {
                let mut lc = raw;
                let mut llast = 0u32;
                let mut key: Option<MapKey> = None;
                let mut leaf_entries = BTreeMap::new();
                let mut prev_key = None;
                let mut steps = Vec::new();
                let mut len = 0usize;
                let mut inner_root: Option<TreeHash> = None;
                while !lc.is_empty() {
                    let (lf, lwt) = read_tag(&mut lc)?;
                    match lf {
                        1 => {
                            check_singular_order(&mut llast, lf)?;
                            expect_wt(lwt, WT_LEN)?;
                            key = Some(decode_map_key(read_len_slice(&mut lc)?)?);
                        }
                        2 => {
                            check_repeated_order(&mut llast, lf)?;
                            expect_wt(lwt, WT_LEN)?;
                            let (k, v) = decode_map_entry(read_len_slice(&mut lc)?, 1)?;
                            insert_ordered_map_entry(&mut leaf_entries, &mut prev_key, k, v)?;
                        }
                        3 => {
                            check_repeated_order(&mut llast, lf)?;
                            expect_wt(lwt, WT_LEN)?;
                            steps.push(decode_keyed_map_step(read_len_slice(&mut lc)?)?);
                        }
                        4 => {
                            check_singular_order(&mut llast, lf)?;
                            expect_wt(lwt, WT_VARINT)?;
                            len = read_usize_u64(&mut lc)?;
                        }
                        5 => {
                            check_singular_order(&mut llast, lf)?;
                            expect_wt(lwt, WT_LEN)?;
                            inner_root = Some(decode_tree_hash(read_len_slice(&mut lc)?)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                KeyedMapAbsenceProof::LeafMismatch {
                    key: key.ok_or(RuleError::InvalidMapKeyTag(0))?,
                    leaf_entries,
                    steps,
                    len,
                    inner_root: inner_root.ok_or(RuleError::InvalidDigestLength {
                        expected: 32,
                        got: 0,
                    })?,
                }
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    out.ok_or(RuleError::UnexpectedEof)
}

fn encode_map_field_absence_into(proof: &MapFieldAbsenceProof<TreeHash>, out: &mut Vec<u8>) {
    match proof {
        MapFieldAbsenceProof::FieldAbsent {
            parent_path,
            field_number,
            sibling_fields,
            unknown,
            parent_steps,
        } => write_submessage(
            1,
            |b| {
                write_submessage(1, |pb| encode_field_path(parent_path, pb), b);
                write_uint32_implicit(2, *field_number, b);
                encode_field_entries(sibling_fields, 3, b);
                for u in unknown {
                    write_submessage(4, |ub| encode_unknown_field(u, ub), b);
                }
                for s in parent_steps {
                    write_submessage(5, |sb| encode_proof_step(s, sb), b);
                }
            },
            out,
        ),
        MapFieldAbsenceProof::EntryAbsent {
            path_to_map,
            target_key,
            entries,
            steps,
        } => write_submessage(
            2,
            |b| {
                write_submessage(1, |pb| encode_field_path(path_to_map, pb), b);
                write_submessage(2, |kb| encode_map_key(target_key, kb), b);
                encode_map_entries(entries, 3, b);
                for s in steps {
                    write_submessage(4, |sb| encode_proof_step(s, sb), b);
                }
            },
            out,
        ),
        MapFieldAbsenceProof::MapCollectionAbsent {
            path_to_map,
            proof,
            steps,
        } => write_submessage(
            3,
            |b| {
                write_submessage(1, |pb| encode_field_path(path_to_map, pb), b);
                write_submessage(2, |ab| encode_keyed_map_absence_into(proof, ab), b);
                for s in steps {
                    write_submessage(3, |sb| encode_proof_step(s, sb), b);
                }
            },
            out,
        ),
    }
}

fn decode_map_field_absence_slice(
    mut cur: &[u8],
) -> Result<MapFieldAbsenceProof<TreeHash>, RuleError> {
    let mut out: Option<MapFieldAbsenceProof<TreeHash>> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if out.is_some() {
            return Err(RuleError::InvalidCollectionShape);
        }
        expect_wt(wt, WT_LEN)?;
        let raw = read_len_slice(&mut cur)?;
        out = Some(match field {
            1 => {
                let mut fc = raw;
                let mut flast = 0u32;
                let mut parent_path = FieldPath::new(Vec::new());
                let mut field_number = 0u32;
                let mut sibling_fields = BTreeMap::new();
                let mut prev_field = 0u32;
                let mut unknown = Vec::new();
                let mut parent_steps = Vec::new();
                while !fc.is_empty() {
                    let (ff, fwt) = read_tag(&mut fc)?;
                    match ff {
                        1 => {
                            check_singular_order(&mut flast, ff)?;
                            expect_wt(fwt, WT_LEN)?;
                            parent_path = decode_field_path(read_len_slice(&mut fc)?)?;
                        }
                        2 => {
                            check_singular_order(&mut flast, ff)?;
                            expect_wt(fwt, WT_VARINT)?;
                            field_number = read_u32_varint(&mut fc)?;
                        }
                        3 => {
                            check_repeated_order(&mut flast, ff)?;
                            expect_wt(fwt, WT_LEN)?;
                            let (num, val) = decode_field_entry(read_len_slice(&mut fc)?, 1)?;
                            insert_ordered_field_entry(
                                &mut sibling_fields,
                                &mut prev_field,
                                num,
                                val,
                            )?;
                        }
                        4 => {
                            check_repeated_order(&mut flast, ff)?;
                            expect_wt(fwt, WT_LEN)?;
                            unknown.push(decode_unknown_field(read_len_slice(&mut fc)?)?);
                        }
                        5 => {
                            check_repeated_order(&mut flast, ff)?;
                            expect_wt(fwt, WT_LEN)?;
                            parent_steps.push(decode_proof_step(read_len_slice(&mut fc)?)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                if field_number == 0 {
                    return Err(RuleError::InvalidFieldNumber(0));
                }
                MapFieldAbsenceProof::FieldAbsent {
                    parent_path,
                    field_number,
                    sibling_fields,
                    unknown,
                    parent_steps,
                }
            }
            2 => {
                let mut ec = raw;
                let mut elast = 0u32;
                let mut path_to_map = FieldPath::new(Vec::new());
                let mut target_key: Option<MapKey> = None;
                let mut entries = BTreeMap::new();
                let mut prev_key = None;
                let mut steps = Vec::new();
                while !ec.is_empty() {
                    let (ef, ewt) = read_tag(&mut ec)?;
                    match ef {
                        1 => {
                            check_singular_order(&mut elast, ef)?;
                            expect_wt(ewt, WT_LEN)?;
                            path_to_map = decode_field_path(read_len_slice(&mut ec)?)?;
                        }
                        2 => {
                            check_singular_order(&mut elast, ef)?;
                            expect_wt(ewt, WT_LEN)?;
                            target_key = Some(decode_map_key(read_len_slice(&mut ec)?)?);
                        }
                        3 => {
                            check_repeated_order(&mut elast, ef)?;
                            expect_wt(ewt, WT_LEN)?;
                            let (k, v) = decode_map_entry(read_len_slice(&mut ec)?, 1)?;
                            insert_ordered_map_entry(&mut entries, &mut prev_key, k, v)?;
                        }
                        4 => {
                            check_repeated_order(&mut elast, ef)?;
                            expect_wt(ewt, WT_LEN)?;
                            steps.push(decode_proof_step(read_len_slice(&mut ec)?)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                MapFieldAbsenceProof::EntryAbsent {
                    path_to_map,
                    target_key: target_key.ok_or(RuleError::InvalidMapKeyTag(0))?,
                    entries,
                    steps,
                }
            }
            3 => {
                let mut cc = raw;
                let mut clast = 0u32;
                let mut path_to_map = FieldPath::new(Vec::new());
                let mut proof: Option<KeyedMapAbsenceProof<TreeHash>> = None;
                let mut steps = Vec::new();
                while !cc.is_empty() {
                    let (cf, cwt) = read_tag(&mut cc)?;
                    match cf {
                        1 => {
                            check_singular_order(&mut clast, cf)?;
                            expect_wt(cwt, WT_LEN)?;
                            path_to_map = decode_field_path(read_len_slice(&mut cc)?)?;
                        }
                        2 => {
                            check_singular_order(&mut clast, cf)?;
                            expect_wt(cwt, WT_LEN)?;
                            proof = Some(decode_keyed_map_absence_slice(read_len_slice(&mut cc)?)?);
                        }
                        3 => {
                            check_repeated_order(&mut clast, cf)?;
                            expect_wt(cwt, WT_LEN)?;
                            steps.push(decode_proof_step(read_len_slice(&mut cc)?)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                MapFieldAbsenceProof::MapCollectionAbsent {
                    path_to_map,
                    proof: proof.ok_or(RuleError::UnexpectedEof)?,
                    steps,
                }
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    out.ok_or(RuleError::UnexpectedEof)
}

fn encode_cut_commitment_into(cut: &CutCommitment<TreeHash>, out: &mut Vec<u8>) {
    write_uint64_implicit(1, cut.cut_sequence, out);
    write_submessage(2, |b| encode_tree_hash(&cut.state_root, b), out);
    write_submessage(3, |b| encode_tree_hash(&cut.derived_index_root, b), out);
    write_bytes_field(4, &cut.schema_digest, out);
}

fn decode_cut_commitment_slice(mut cur: &[u8]) -> Result<CutCommitment<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut cut_sequence = 0u64;
    let mut state_root: Option<TreeHash> = None;
    let mut derived_index_root: Option<TreeHash> = None;
    let mut schema_digest: Option<[u8; 32]> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                cut_sequence = read_varint_u64(&mut cur)?;
            }
            2 => {
                expect_wt(wt, WT_LEN)?;
                state_root = Some(decode_tree_hash(read_len_slice(&mut cur)?)?);
            }
            3 => {
                expect_wt(wt, WT_LEN)?;
                derived_index_root = Some(decode_tree_hash(read_len_slice(&mut cur)?)?);
            }
            4 => {
                expect_wt(wt, WT_LEN)?;
                let raw = read_len_slice(&mut cur)?;
                if raw.len() != 32 {
                    return Err(RuleError::InvalidDigestLength {
                        expected: 32,
                        got: raw.len(),
                    });
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(raw);
                schema_digest = Some(arr);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(CutCommitment {
        cut_sequence,
        state_root: state_root.ok_or(RuleError::InvalidDigestLength {
            expected: 32,
            got: 0,
        })?,
        derived_index_root: derived_index_root.ok_or(RuleError::InvalidDigestLength {
            expected: 32,
            got: 0,
        })?,
        schema_digest: schema_digest.ok_or(RuleError::InvalidDigestLength {
            expected: 32,
            got: 0,
        })?,
    })
}

fn encode_cut_windowed_washout_into(proof: &CutWindowedWashoutProof<TreeHash>, out: &mut Vec<u8>) {
    match proof {
        CutWindowedWashoutProof::ConceptAbsent(p) => {
            write_submessage(1, |b| encode_map_field_absence_into(p, b), out)
        }
        CutWindowedWashoutProof::DisjointIntervals(p) => {
            write_submessage(2, |b| encode_field_proof_into(p, b), out)
        }
        CutWindowedWashoutProof::DisjointIntervalRange(p) => {
            write_submessage(3, |b| encode_field_byte_range_proof_into(p, b), out)
        }
    }
}

fn decode_cut_windowed_washout_slice(
    mut cur: &[u8],
) -> Result<CutWindowedWashoutProof<TreeHash>, RuleError> {
    let mut out: Option<CutWindowedWashoutProof<TreeHash>> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if out.is_some() {
            return Err(RuleError::InvalidCollectionShape);
        }
        expect_wt(wt, WT_LEN)?;
        let raw = read_len_slice(&mut cur)?;
        out = Some(match field {
            1 => CutWindowedWashoutProof::ConceptAbsent(decode_map_field_absence_slice(raw)?),
            2 => CutWindowedWashoutProof::DisjointIntervals(decode_field_proof_slice(raw)?),
            3 => CutWindowedWashoutProof::DisjointIntervalRange(
                decode_field_byte_range_proof_slice(raw)?,
            ),
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    out.ok_or(RuleError::UnexpectedEof)
}

fn encode_km_sibling_proof_into(p: &KeyedMapSiblingProof<TreeHash>, out: &mut Vec<u8>) {
    match p {
        KeyedMapSiblingProof::SingleLeaf(entries) => {
            write_submessage(1, |b| encode_map_entries(entries, 1, b), out);
        }
        KeyedMapSiblingProof::InternalSlots(slots) => {
            write_submessage(
                2,
                |b| {
                    for (&slot, digest) in slots {
                        write_submessage(
                            1,
                            |sb| {
                                write_uint32_implicit(1, slot, sb);
                                write_submessage(2, |db| encode_tree_hash(digest, db), sb);
                            },
                            b,
                        );
                    }
                },
                out,
            );
        }
        KeyedMapSiblingProof::MultiLeaf(entries) => {
            write_submessage(3, |b| encode_map_entries(entries, 1, b), out);
        }
    }
}

fn decode_km_sibling_proof_slice(
    mut cur: &[u8],
) -> Result<KeyedMapSiblingProof<TreeHash>, RuleError> {
    let mut out: Option<KeyedMapSiblingProof<TreeHash>> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if out.is_some() {
            return Err(RuleError::InvalidCollectionShape);
        }
        expect_wt(wt, WT_LEN)?;
        let mut inner = read_len_slice(&mut cur)?;
        out = Some(match field {
            1 | 3 => {
                let mut map = BTreeMap::new();
                let mut prev_key: Option<MapKey> = None;
                let mut ilast = 0u32;
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_repeated_order(&mut ilast, f)?;
                    if f != 1 {
                        return Err(RuleError::InvalidFieldNumber(f));
                    }
                    expect_wt(w, WT_LEN)?;
                    let (k, v) = decode_map_entry(read_len_slice(&mut inner)?, 0)?;
                    insert_ordered_map_entry(&mut map, &mut prev_key, k, v)?;
                }
                if field == 1 {
                    KeyedMapSiblingProof::SingleLeaf(map)
                } else {
                    KeyedMapSiblingProof::MultiLeaf(map)
                }
            }
            2 => {
                let mut slots = BTreeMap::new();
                let mut prev_slot = 0u32;
                let mut ilast = 0u32;
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_repeated_order(&mut ilast, f)?;
                    if f != 1 {
                        return Err(RuleError::InvalidFieldNumber(f));
                    }
                    expect_wt(w, WT_LEN)?;
                    let mut sc = read_len_slice(&mut inner)?;
                    let mut slast = 0u32;
                    let mut slot = 0u32;
                    let mut digest: Option<TreeHash> = None;
                    while !sc.is_empty() {
                        let (sf, sw) = read_tag(&mut sc)?;
                        check_singular_order(&mut slast, sf)?;
                        match sf {
                            1 => {
                                expect_wt(sw, WT_VARINT)?;
                                slot = read_u32_varint(&mut sc)?;
                            }
                            2 => {
                                expect_wt(sw, WT_LEN)?;
                                digest = Some(decode_tree_hash(read_len_slice(&mut sc)?)?);
                            }
                            other => return Err(RuleError::InvalidFieldNumber(other)),
                        }
                    }
                    if slot <= prev_slot {
                        return Err(RuleError::NonAscendingFieldNumber {
                            prev: prev_slot,
                            got: slot,
                        });
                    }
                    prev_slot = slot;
                    slots.insert(
                        slot,
                        digest.ok_or(RuleError::InvalidDigestLength {
                            expected: 32,
                            got: 0,
                        })?,
                    );
                }
                KeyedMapSiblingProof::InternalSlots(slots)
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    out.ok_or(RuleError::UnexpectedEof)
}

fn encode_keyed_map_update_into(w: &KeyedMapUpdateWitness<TreeHash>, out: &mut Vec<u8>) {
    write_submessage(1, |b| encode_map_key(&w.key, b), out);
    if let Some(ref ov) = w.old_value {
        write_submessage(2, |b| encode_proof_value(ov, b), out);
    }
    if let Some(ref nv) = w.new_value {
        write_submessage(3, |b| encode_proof_value(nv, b), out);
    }
    encode_map_entries(&w.sibling_entries, 4, out);
    for st in &w.steps {
        write_submessage(5, |b| encode_keyed_map_step(st, b), out);
    }
    write_uint64_implicit(6, w.old_len as u64, out);
    if let Some(ref inner) = w.old_inner_root {
        write_submessage(7, |b| encode_tree_hash(inner, b), out);
    }
    if let Some(ref sp) = w.sibling_proof {
        write_submessage(8, |b| encode_km_sibling_proof_into(sp, b), out);
    }
}

fn decode_keyed_map_update_slice(
    mut cur: &[u8],
) -> Result<KeyedMapUpdateWitness<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut key: Option<MapKey> = None;
    let mut old_value: Option<ProofValue<TreeHash>> = None;
    let mut new_value: Option<ProofValue<TreeHash>> = None;
    let mut sibling_entries = BTreeMap::new();
    let mut prev_key: Option<MapKey> = None;
    let mut steps = Vec::new();
    let mut old_len = 0usize;
    let mut old_inner_root: Option<TreeHash> = None;
    let mut sibling_proof: Option<KeyedMapSiblingProof<TreeHash>> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        if matches!(field, 4 | 5) {
            check_repeated_order(&mut last, field)?;
        } else {
            check_singular_order(&mut last, field)?;
        }
        match field {
            1 => {
                expect_wt(wt, WT_LEN)?;
                key = Some(decode_map_key(read_len_slice(&mut cur)?)?);
            }
            2 => {
                expect_wt(wt, WT_LEN)?;
                old_value = Some(decode_proof_value(read_len_slice(&mut cur)?, 0)?);
            }
            3 => {
                expect_wt(wt, WT_LEN)?;
                new_value = Some(decode_proof_value(read_len_slice(&mut cur)?, 0)?);
            }
            4 => {
                expect_wt(wt, WT_LEN)?;
                let (k, v) = decode_map_entry(read_len_slice(&mut cur)?, 0)?;
                insert_ordered_map_entry(&mut sibling_entries, &mut prev_key, k, v)?;
            }
            5 => {
                expect_wt(wt, WT_LEN)?;
                steps.push(decode_keyed_map_step(read_len_slice(&mut cur)?)?);
            }
            6 => {
                expect_wt(wt, WT_VARINT)?;
                old_len = read_usize_u64(&mut cur)?;
            }
            7 => {
                expect_wt(wt, WT_LEN)?;
                old_inner_root = Some(decode_tree_hash(read_len_slice(&mut cur)?)?);
            }
            8 => {
                expect_wt(wt, WT_LEN)?;
                sibling_proof = Some(decode_km_sibling_proof_slice(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(KeyedMapUpdateWitness {
        key: key.ok_or(RuleError::InvalidMapKeyTag(0))?,
        old_value,
        new_value,
        sibling_entries,
        steps,
        old_len,
        old_inner_root,
        sibling_proof,
    })
}

fn encode_witness_elem_edit_into(ed: &WitnessElementEdit<TreeHash>, out: &mut Vec<u8>) {
    match ed {
        WitnessElementEdit::Replace { index, old, new } => {
            write_submessage(
                1,
                |b| {
                    write_uint64_implicit(1, *index as u64, b);
                    write_submessage(2, |vb| encode_proof_value(old, vb), b);
                    write_submessage(3, |vb| encode_proof_value(new, vb), b);
                },
                out,
            );
        }
        WitnessElementEdit::Descend { index, node } => {
            write_submessage(
                2,
                |b| {
                    write_uint64_implicit(1, *index as u64, b);
                    write_submessage(2, |nb| encode_witness_node_into(node, nb), b);
                },
                out,
            );
        }
        WitnessElementEdit::Remove { index, old } => {
            write_submessage(
                3,
                |b| {
                    write_uint64_implicit(1, *index as u64, b);
                    write_submessage(2, |vb| encode_proof_value(old, vb), b);
                },
                out,
            );
        }
        WitnessElementEdit::InsertAfter { after_index, new } => {
            write_submessage(
                4,
                |b| {
                    if let Some(idx) = after_index {
                        write_bool_implicit(1, true, b);
                        write_uint64_implicit(2, *idx as u64, b);
                    }
                    write_submessage(3, |vb| encode_proof_value(new, vb), b);
                },
                out,
            );
        }
    }
}

fn decode_witness_elem_edit_slice(
    mut cur: &[u8],
    depth: usize,
) -> Result<WitnessElementEdit<TreeHash>, RuleError> {
    let mut out: Option<WitnessElementEdit<TreeHash>> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if out.is_some() {
            return Err(RuleError::InvalidCollectionShape);
        }
        expect_wt(wt, WT_LEN)?;
        let mut inner = read_len_slice(&mut cur)?;
        let mut ilast = 0u32;
        out = Some(match field {
            1 => {
                let mut index = 0usize;
                let mut old: Option<ProofValue<TreeHash>> = None;
                let mut new: Option<ProofValue<TreeHash>> = None;
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_singular_order(&mut ilast, f)?;
                    match f {
                        1 => {
                            expect_wt(w, WT_VARINT)?;
                            index = read_usize_u64(&mut inner)?;
                        }
                        2 => {
                            expect_wt(w, WT_LEN)?;
                            old = Some(decode_proof_value(read_len_slice(&mut inner)?, depth)?);
                        }
                        3 => {
                            expect_wt(w, WT_LEN)?;
                            new = Some(decode_proof_value(read_len_slice(&mut inner)?, depth)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                WitnessElementEdit::Replace {
                    index,
                    old: old.ok_or(RuleError::InvalidFieldKindTag(0))?,
                    new: new.ok_or(RuleError::InvalidFieldKindTag(0))?,
                }
            }
            2 => {
                let mut index = 0usize;
                let mut node: Option<WitnessNode<TreeHash>> = None;
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_singular_order(&mut ilast, f)?;
                    match f {
                        1 => {
                            expect_wt(w, WT_VARINT)?;
                            index = read_usize_u64(&mut inner)?;
                        }
                        2 => {
                            expect_wt(w, WT_LEN)?;
                            node = Some(decode_witness_node_slice(
                                read_len_slice(&mut inner)?,
                                depth + 1,
                            )?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                WitnessElementEdit::Descend {
                    index,
                    node: node.ok_or(RuleError::UnexpectedEof)?,
                }
            }
            3 => {
                let mut index = 0usize;
                let mut old: Option<ProofValue<TreeHash>> = None;
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_singular_order(&mut ilast, f)?;
                    match f {
                        1 => {
                            expect_wt(w, WT_VARINT)?;
                            index = read_usize_u64(&mut inner)?;
                        }
                        2 => {
                            expect_wt(w, WT_LEN)?;
                            old = Some(decode_proof_value(read_len_slice(&mut inner)?, depth)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                WitnessElementEdit::Remove {
                    index,
                    old: old.ok_or(RuleError::InvalidFieldKindTag(0))?,
                }
            }
            4 => {
                let mut has_after = false;
                let mut after = 0usize;
                let mut new: Option<ProofValue<TreeHash>> = None;
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_singular_order(&mut ilast, f)?;
                    match f {
                        1 => {
                            expect_wt(w, WT_VARINT)?;
                            has_after = read_bool(&mut inner)?;
                        }
                        2 => {
                            expect_wt(w, WT_VARINT)?;
                            after = read_usize_u64(&mut inner)?;
                        }
                        3 => {
                            expect_wt(w, WT_LEN)?;
                            new = Some(decode_proof_value(read_len_slice(&mut inner)?, depth)?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                if !has_after && after != 0 {
                    return Err(RuleError::WitnessMismatch);
                }
                WitnessElementEdit::InsertAfter {
                    after_index: has_after.then_some(after),
                    new: new.ok_or(RuleError::InvalidFieldKindTag(0))?,
                }
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    out.ok_or(RuleError::UnexpectedEof)
}

fn encode_witness_map_edit_into(ed: &WitnessMapEdit<TreeHash>, out: &mut Vec<u8>) {
    match ed {
        WitnessMapEdit::Insert { new } => {
            write_submessage(1, |b| encode_proof_value(new, b), out);
        }
        WitnessMapEdit::Replace { old, new } => {
            write_submessage(
                2,
                |b| {
                    write_submessage(1, |vb| encode_proof_value(old, vb), b);
                    write_submessage(2, |vb| encode_proof_value(new, vb), b);
                },
                out,
            );
        }
        WitnessMapEdit::Descend(node) => {
            write_submessage(3, |b| encode_witness_node_into(node, b), out);
        }
        WitnessMapEdit::Remove { old } => {
            write_submessage(4, |b| encode_proof_value(old, b), out);
        }
    }
}

fn decode_witness_map_edit_slice(
    mut cur: &[u8],
    depth: usize,
) -> Result<WitnessMapEdit<TreeHash>, RuleError> {
    let mut out: Option<WitnessMapEdit<TreeHash>> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if out.is_some() {
            return Err(RuleError::InvalidCollectionShape);
        }
        expect_wt(wt, WT_LEN)?;
        let raw = read_len_slice(&mut cur)?;
        out = Some(match field {
            1 => WitnessMapEdit::Insert {
                new: decode_proof_value(raw, depth)?,
            },
            2 => {
                let mut inner = raw;
                let mut ilast = 0u32;
                let mut old: Option<ProofValue<TreeHash>> = None;
                let mut new: Option<ProofValue<TreeHash>> = None;
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_singular_order(&mut ilast, f)?;
                    expect_wt(w, WT_LEN)?;
                    match f {
                        1 => old = Some(decode_proof_value(read_len_slice(&mut inner)?, depth)?),
                        2 => new = Some(decode_proof_value(read_len_slice(&mut inner)?, depth)?),
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                WitnessMapEdit::Replace {
                    old: old.ok_or(RuleError::InvalidFieldKindTag(0))?,
                    new: new.ok_or(RuleError::InvalidFieldKindTag(0))?,
                }
            }
            3 => WitnessMapEdit::Descend(decode_witness_node_slice(raw, depth + 1)?),
            4 => WitnessMapEdit::Remove {
                old: decode_proof_value(raw, depth)?,
            },
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    out.ok_or(RuleError::UnexpectedEof)
}

fn encode_witness_field_edit_into(ed: &WitnessFieldEdit<TreeHash>, out: &mut Vec<u8>) {
    match ed {
        WitnessFieldEdit::Leaf { old, new } => {
            write_submessage(
                1,
                |b| {
                    if let Some(ov) = old {
                        write_submessage(1, |vb| encode_proof_value(ov, vb), b);
                    }
                    if let Some(nv) = new {
                        write_submessage(2, |vb| encode_proof_value(nv, vb), b);
                    }
                },
                out,
            );
        }
        WitnessFieldEdit::Descend(node) => {
            write_submessage(2, |b| encode_witness_node_into(node, b), out);
        }
        WitnessFieldEdit::Repeated {
            old_len,
            untouched,
            edits,
        } => {
            write_submessage(
                3,
                |b| {
                    write_uint64_implicit(1, *old_len as u64, b);
                    for (&idx, val) in untouched {
                        write_submessage(
                            2,
                            |ib| {
                                write_uint64_implicit(1, idx as u64, ib);
                                write_submessage(2, |vb| encode_proof_value(val, vb), ib);
                            },
                            b,
                        );
                    }
                    for e in edits {
                        write_submessage(3, |eb| encode_witness_elem_edit_into(e, eb), b);
                    }
                },
                out,
            );
        }
        WitnessFieldEdit::Map { untouched, edits } => {
            write_submessage(
                4,
                |b| {
                    encode_map_entries(untouched, 1, b);
                    for (k, e) in edits {
                        write_submessage(
                            2,
                            |eb| {
                                write_submessage(1, |kb| encode_map_key(k, kb), eb);
                                write_submessage(2, |mb| encode_witness_map_edit_into(e, mb), eb);
                            },
                            b,
                        );
                    }
                },
                out,
            );
        }
        WitnessFieldEdit::MapCollection { updates } => {
            write_submessage(
                5,
                |b| {
                    for u in updates {
                        write_submessage(1, |ub| encode_keyed_map_update_into(u, ub), b);
                    }
                },
                out,
            );
        }
    }
}

fn decode_witness_field_edit_slice(
    mut cur: &[u8],
    depth: usize,
) -> Result<WitnessFieldEdit<TreeHash>, RuleError> {
    let mut out: Option<WitnessFieldEdit<TreeHash>> = None;
    let mut last = 0u32;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        if out.is_some() {
            return Err(RuleError::InvalidCollectionShape);
        }
        expect_wt(wt, WT_LEN)?;
        let mut inner = read_len_slice(&mut cur)?;
        let mut ilast = 0u32;
        out = Some(match field {
            1 => {
                let mut old: Option<ProofValue<TreeHash>> = None;
                let mut new: Option<ProofValue<TreeHash>> = None;
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_singular_order(&mut ilast, f)?;
                    expect_wt(w, WT_LEN)?;
                    match f {
                        1 => old = Some(decode_proof_value(read_len_slice(&mut inner)?, depth)?),
                        2 => new = Some(decode_proof_value(read_len_slice(&mut inner)?, depth)?),
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                WitnessFieldEdit::Leaf { old, new }
            }
            2 => WitnessFieldEdit::Descend(decode_witness_node_slice(inner, depth + 1)?),
            3 => {
                let mut old_len = 0usize;
                let mut untouched = BTreeMap::new();
                let mut prev_idx: Option<usize> = None;
                let mut edits = Vec::new();
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    if matches!(f, 2 | 3) {
                        check_repeated_order(&mut ilast, f)?;
                    } else {
                        check_singular_order(&mut ilast, f)?;
                    }
                    match f {
                        1 => {
                            expect_wt(w, WT_VARINT)?;
                            old_len = read_usize_u64(&mut inner)?;
                        }
                        2 => {
                            expect_wt(w, WT_LEN)?;
                            let mut ic = read_len_slice(&mut inner)?;
                            let mut clast = 0u32;
                            let mut idx = 0usize;
                            let mut val: Option<ProofValue<TreeHash>> = None;
                            while !ic.is_empty() {
                                let (cf, cw) = read_tag(&mut ic)?;
                                check_singular_order(&mut clast, cf)?;
                                match cf {
                                    1 => {
                                        expect_wt(cw, WT_VARINT)?;
                                        idx = read_usize_u64(&mut ic)?;
                                    }
                                    2 => {
                                        expect_wt(cw, WT_LEN)?;
                                        val = Some(decode_proof_value(
                                            read_len_slice(&mut ic)?,
                                            depth,
                                        )?);
                                    }
                                    other => return Err(RuleError::InvalidFieldNumber(other)),
                                }
                            }
                            if let Some(p) = prev_idx
                                && idx <= p
                            {
                                return Err(RuleError::WitnessMismatch);
                            }
                            prev_idx = Some(idx);
                            untouched.insert(idx, val.ok_or(RuleError::InvalidFieldKindTag(0))?);
                        }
                        3 => {
                            expect_wt(w, WT_LEN)?;
                            edits.push(decode_witness_elem_edit_slice(
                                read_len_slice(&mut inner)?,
                                depth,
                            )?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                WitnessFieldEdit::Repeated {
                    old_len,
                    untouched,
                    edits,
                }
            }
            4 => {
                let mut untouched = BTreeMap::new();
                let mut prev_u_key: Option<MapKey> = None;
                let mut edits = BTreeMap::new();
                let mut prev_e_key: Option<MapKey> = None;
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_repeated_order(&mut ilast, f)?;
                    expect_wt(w, WT_LEN)?;
                    match f {
                        1 => {
                            let (k, v) = decode_map_entry(read_len_slice(&mut inner)?, depth)?;
                            insert_ordered_map_entry(&mut untouched, &mut prev_u_key, k, v)?;
                        }
                        2 => {
                            let mut ec = read_len_slice(&mut inner)?;
                            let mut elast = 0u32;
                            let mut key: Option<MapKey> = None;
                            let mut edit: Option<WitnessMapEdit<TreeHash>> = None;
                            while !ec.is_empty() {
                                let (ef, ew) = read_tag(&mut ec)?;
                                check_singular_order(&mut elast, ef)?;
                                expect_wt(ew, WT_LEN)?;
                                match ef {
                                    1 => key = Some(decode_map_key(read_len_slice(&mut ec)?)?),
                                    2 => {
                                        edit = Some(decode_witness_map_edit_slice(
                                            read_len_slice(&mut ec)?,
                                            depth,
                                        )?)
                                    }
                                    other => return Err(RuleError::InvalidFieldNumber(other)),
                                }
                            }
                            let key = key.ok_or(RuleError::InvalidMapKeyTag(0))?;
                            let edit = edit.ok_or(RuleError::UnexpectedEof)?;
                            if let Some(prev) = &prev_e_key {
                                if prev.as_ref().discriminant_rank()
                                    != key.as_ref().discriminant_rank()
                                {
                                    return Err(RuleError::NonUniformMapKeyType);
                                }
                                if key <= *prev {
                                    return Err(RuleError::NonAscendingMapKey);
                                }
                            }
                            prev_e_key = Some(key.clone());
                            edits.insert(key, edit);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                WitnessFieldEdit::Map { untouched, edits }
            }
            5 => {
                let mut updates = Vec::new();
                while !inner.is_empty() {
                    let (f, w) = read_tag(&mut inner)?;
                    check_repeated_order(&mut ilast, f)?;
                    if f != 1 {
                        return Err(RuleError::InvalidFieldNumber(f));
                    }
                    expect_wt(w, WT_LEN)?;
                    updates.push(decode_keyed_map_update_slice(read_len_slice(&mut inner)?)?);
                }
                WitnessFieldEdit::MapCollection { updates }
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        });
    }
    out.ok_or(RuleError::UnexpectedEof)
}

fn encode_witness_node_into(node: &WitnessNode<TreeHash>, out: &mut Vec<u8>) {
    let nk = match node.kind {
        NodeKind::Message => 0u32,
        NodeKind::Bucket => 1u32,
    };
    write_uint32_implicit(1, nk, out);
    encode_field_entries(&node.untouched_fields, 2, out);
    for (&fnum, edit) in &node.edited_fields {
        write_submessage(
            3,
            |b| {
                write_uint32_implicit(1, fnum, b);
                write_submessage(2, |eb| encode_witness_field_edit_into(edit, eb), b);
            },
            out,
        );
    }
    for u in &node.unknown {
        write_submessage(4, |b| encode_unknown_field(u, b), out);
    }
}

fn decode_witness_node_slice(
    mut cur: &[u8],
    depth: usize,
) -> Result<WitnessNode<TreeHash>, RuleError> {
    if depth > DEFAULT_MAX_DECODE_DEPTH {
        return Err(RuleError::MaxDepthExceeded(DEFAULT_MAX_DECODE_DEPTH));
    }
    let mut last = 0u32;
    let mut kind = NodeKind::Message;
    let mut untouched_fields = BTreeMap::new();
    let mut prev_u_fnum = 0u32;
    let mut edited_fields = BTreeMap::new();
    let mut prev_e_fnum = 0u32;
    let mut unknown = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        if matches!(field, 2..=4) {
            check_repeated_order(&mut last, field)?;
        } else {
            check_singular_order(&mut last, field)?;
        }
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                kind = match read_u32_varint(&mut cur)? {
                    0 => NodeKind::Message,
                    1 => NodeKind::Bucket,
                    _ => return Err(RuleError::InvalidCollectionShape),
                };
            }
            2 => {
                expect_wt(wt, WT_LEN)?;
                let (num, val) = decode_field_entry(read_len_slice(&mut cur)?, depth)?;
                insert_ordered_field_entry(&mut untouched_fields, &mut prev_u_fnum, num, val)?;
            }
            3 => {
                expect_wt(wt, WT_LEN)?;
                let mut ec = read_len_slice(&mut cur)?;
                let mut elast = 0u32;
                let mut fnum = 0u32;
                let mut edit: Option<WitnessFieldEdit<TreeHash>> = None;
                while !ec.is_empty() {
                    let (ef, ew) = read_tag(&mut ec)?;
                    check_singular_order(&mut elast, ef)?;
                    match ef {
                        1 => {
                            expect_wt(ew, WT_VARINT)?;
                            fnum = read_u32_varint(&mut ec)?;
                        }
                        2 => {
                            expect_wt(ew, WT_LEN)?;
                            edit = Some(decode_witness_field_edit_slice(
                                read_len_slice(&mut ec)?,
                                depth,
                            )?);
                        }
                        other => return Err(RuleError::InvalidFieldNumber(other)),
                    }
                }
                if fnum == 0 {
                    return Err(RuleError::InvalidFieldNumber(0));
                }
                if fnum <= prev_e_fnum {
                    return Err(RuleError::NonAscendingFieldNumber {
                        prev: prev_e_fnum,
                        got: fnum,
                    });
                }
                prev_e_fnum = fnum;
                edited_fields.insert(fnum, edit.ok_or(RuleError::UnexpectedEof)?);
            }
            4 => {
                expect_wt(wt, WT_LEN)?;
                unknown.push(decode_unknown_field(read_len_slice(&mut cur)?)?);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(WitnessNode {
        kind,
        untouched_fields,
        edited_fields,
        unknown,
    })
}

fn encode_cut_transition_witness_into(w: &CutTransitionWitness<TreeHash>, out: &mut Vec<u8>) {
    write_submessage(1, |b| encode_cut_commitment_into(&w.prev_cut, b), out);
    write_submessage(2, |b| encode_cut_commitment_into(&w.next_cut, b), out);
    write_submessage(3, |b| encode_witness_node_into(&w.state_witness, b), out);
    write_submessage(
        4,
        |b| encode_witness_node_into(&w.derived_index_witness, b),
        out,
    );
    for fp in &w.pre_state_reads {
        write_submessage(5, |b| encode_field_proof_into(fp, b), out);
    }
    for fp in &w.post_state_reads {
        write_submessage(6, |b| encode_field_proof_into(fp, b), out);
    }
    for fp in &w.pre_index_reads {
        write_submessage(7, |b| encode_field_proof_into(fp, b), out);
    }
    for fp in &w.post_index_reads {
        write_submessage(8, |b| encode_field_proof_into(fp, b), out);
    }
    for abs in &w.pre_index_absences {
        write_submessage(9, |b| encode_map_field_absence_into(abs, b), out);
    }
}

fn decode_cut_transition_witness_slice(
    mut cur: &[u8],
) -> Result<CutTransitionWitness<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut prev_cut: Option<CutCommitment<TreeHash>> = None;
    let mut next_cut: Option<CutCommitment<TreeHash>> = None;
    let mut state_witness: Option<WitnessNode<TreeHash>> = None;
    let mut derived_index_witness: Option<WitnessNode<TreeHash>> = None;
    let mut pre_state_reads = Vec::new();
    let mut post_state_reads = Vec::new();
    let mut pre_index_reads = Vec::new();
    let mut post_index_reads = Vec::new();
    let mut pre_index_absences = Vec::new();
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        if matches!(field, 5..=9) {
            check_repeated_order(&mut last, field)?;
        } else {
            check_singular_order(&mut last, field)?;
        }
        expect_wt(wt, WT_LEN)?;
        let raw = read_len_slice(&mut cur)?;
        match field {
            1 => prev_cut = Some(decode_cut_commitment_slice(raw)?),
            2 => next_cut = Some(decode_cut_commitment_slice(raw)?),
            3 => state_witness = Some(decode_witness_node_slice(raw, 0)?),
            4 => derived_index_witness = Some(decode_witness_node_slice(raw, 0)?),
            5 => pre_state_reads.push(decode_field_proof_slice(raw)?),
            6 => post_state_reads.push(decode_field_proof_slice(raw)?),
            7 => pre_index_reads.push(decode_field_proof_slice(raw)?),
            8 => post_index_reads.push(decode_field_proof_slice(raw)?),
            9 => pre_index_absences.push(decode_map_field_absence_slice(raw)?),
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(CutTransitionWitness {
        prev_cut: prev_cut.ok_or(RuleError::UnexpectedEof)?,
        next_cut: next_cut.ok_or(RuleError::UnexpectedEof)?,
        state_witness: state_witness.ok_or(RuleError::UnexpectedEof)?,
        derived_index_witness: derived_index_witness.ok_or(RuleError::UnexpectedEof)?,
        pre_state_reads,
        post_state_reads,
        pre_index_reads,
        post_index_reads,
        pre_index_absences,
    })
}

fn encode_cut_transition_journal_into(j: &CutTransitionJournal<TreeHash>, out: &mut Vec<u8>) {
    write_submessage(1, |b| encode_tree_hash(&j.prev_cut_digest, b), out);
    write_submessage(2, |b| encode_tree_hash(&j.next_cut_digest, b), out);
    write_uint64_implicit(3, j.prev_cut_sequence, out);
    write_uint64_implicit(4, j.next_cut_sequence, out);
    write_bytes_field(5, &j.schema_digest, out);
}

fn decode_cut_transition_journal_slice(
    mut cur: &[u8],
) -> Result<CutTransitionJournal<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut prev_cut_digest: Option<TreeHash> = None;
    let mut next_cut_digest: Option<TreeHash> = None;
    let mut prev_cut_sequence = 0u64;
    let mut next_cut_sequence = 0u64;
    let mut schema_digest: Option<[u8; 32]> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_LEN)?;
                prev_cut_digest = Some(decode_tree_hash(read_len_slice(&mut cur)?)?);
            }
            2 => {
                expect_wt(wt, WT_LEN)?;
                next_cut_digest = Some(decode_tree_hash(read_len_slice(&mut cur)?)?);
            }
            3 => {
                expect_wt(wt, WT_VARINT)?;
                prev_cut_sequence = read_varint_u64(&mut cur)?;
            }
            4 => {
                expect_wt(wt, WT_VARINT)?;
                next_cut_sequence = read_varint_u64(&mut cur)?;
            }
            5 => {
                expect_wt(wt, WT_LEN)?;
                let raw = read_len_slice(&mut cur)?;
                if raw.len() != 32 {
                    return Err(RuleError::InvalidDigestLength {
                        expected: 32,
                        got: raw.len(),
                    });
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(raw);
                schema_digest = Some(arr);
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    Ok(CutTransitionJournal {
        prev_cut_digest: prev_cut_digest.ok_or(RuleError::InvalidDigestLength {
            expected: 32,
            got: 0,
        })?,
        next_cut_digest: next_cut_digest.ok_or(RuleError::InvalidDigestLength {
            expected: 32,
            got: 0,
        })?,
        prev_cut_sequence,
        next_cut_sequence,
        schema_digest: schema_digest.ok_or(RuleError::InvalidDigestLength {
            expected: 32,
            got: 0,
        })?,
    })
}

// ---------------------------------------------------------------------------
// Public Encode / Decode Functions + Methods
// ---------------------------------------------------------------------------

pub fn encode_tree_hash_wire(hash: &TreeHash) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    encode_tree_hash(hash, &mut out);
    out
}

pub fn decode_tree_hash_wire(bytes: &[u8]) -> Result<TreeHash, RuleError> {
    decode_tree_hash(bytes)
}

pub fn encode_field_proof(proof: &FieldProof<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_field_proof_into(proof, &mut out);
    out
}

pub fn decode_field_proof(bytes: &[u8]) -> Result<FieldProof<TreeHash>, RuleError> {
    decode_field_proof_slice(bytes)
}

pub fn encode_byte_range_proof(proof: &ByteRangeProof<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_byte_range_proof_into(proof, &mut out);
    out
}

pub fn decode_byte_range_proof(bytes: &[u8]) -> Result<ByteRangeProof<TreeHash>, RuleError> {
    decode_byte_range_proof_slice(bytes)
}

pub fn encode_field_byte_range_proof(proof: &FieldByteRangeProof<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_field_byte_range_proof_into(proof, &mut out);
    out
}

pub fn decode_field_byte_range_proof(
    bytes: &[u8],
) -> Result<FieldByteRangeProof<TreeHash>, RuleError> {
    decode_field_byte_range_proof_slice(bytes)
}

pub fn encode_collection_proof(proof: &CollectionProof<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_collection_proof_into(proof, &mut out);
    out
}

pub fn decode_collection_proof(bytes: &[u8]) -> Result<CollectionProof<TreeHash>, RuleError> {
    decode_collection_proof_slice(bytes)
}

pub fn encode_keyed_map_inclusion_proof(proof: &KeyedMapInclusionProof<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_keyed_map_inclusion_into(proof, &mut out);
    out
}

pub fn decode_keyed_map_inclusion_proof(
    bytes: &[u8],
) -> Result<KeyedMapInclusionProof<TreeHash>, RuleError> {
    decode_keyed_map_inclusion_slice(bytes)
}

pub fn encode_keyed_map_absence_proof(proof: &KeyedMapAbsenceProof<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_keyed_map_absence_into(proof, &mut out);
    out
}

pub fn decode_keyed_map_absence_proof(
    bytes: &[u8],
) -> Result<KeyedMapAbsenceProof<TreeHash>, RuleError> {
    decode_keyed_map_absence_slice(bytes)
}

pub fn encode_map_field_absence_proof(proof: &MapFieldAbsenceProof<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_map_field_absence_into(proof, &mut out);
    out
}

pub fn decode_map_field_absence_proof(
    bytes: &[u8],
) -> Result<MapFieldAbsenceProof<TreeHash>, RuleError> {
    decode_map_field_absence_slice(bytes)
}

pub fn encode_cut_commitment(cut: &CutCommitment<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_cut_commitment_into(cut, &mut out);
    out
}

pub fn decode_cut_commitment(bytes: &[u8]) -> Result<CutCommitment<TreeHash>, RuleError> {
    decode_cut_commitment_slice(bytes)
}

pub fn encode_cut_windowed_washout_proof(proof: &CutWindowedWashoutProof<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_cut_windowed_washout_into(proof, &mut out);
    out
}

pub fn decode_cut_windowed_washout_proof(
    bytes: &[u8],
) -> Result<CutWindowedWashoutProof<TreeHash>, RuleError> {
    decode_cut_windowed_washout_slice(bytes)
}

pub fn encode_keyed_map_update_witness(w: &KeyedMapUpdateWitness<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_keyed_map_update_into(w, &mut out);
    out
}

pub fn decode_keyed_map_update_witness(
    bytes: &[u8],
) -> Result<KeyedMapUpdateWitness<TreeHash>, RuleError> {
    decode_keyed_map_update_slice(bytes)
}

pub fn encode_witness_node(node: &WitnessNode<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_witness_node_into(node, &mut out);
    out
}

pub fn decode_witness_node(bytes: &[u8]) -> Result<WitnessNode<TreeHash>, RuleError> {
    decode_witness_node_slice(bytes, 0)
}

pub fn encode_cut_transition_witness(witness: &CutTransitionWitness<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_cut_transition_witness_into(witness, &mut out);
    out
}

pub fn decode_cut_transition_witness(
    bytes: &[u8],
) -> Result<CutTransitionWitness<TreeHash>, RuleError> {
    decode_cut_transition_witness_slice(bytes)
}

pub fn encode_cut_transition_journal(journal: &CutTransitionJournal<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_cut_transition_journal_into(journal, &mut out);
    out
}

pub fn decode_cut_transition_journal(
    bytes: &[u8],
) -> Result<CutTransitionJournal<TreeHash>, RuleError> {
    decode_cut_transition_journal_slice(bytes)
}

/// One-line zero-serde `#![no_std]` zkVM guest entrypoint: decode canonical
/// `protoarc.CutTransitionWitness` wire bytes, authenticate `S0 -> S1`, `I0 -> I1`, and all
/// attached read/absence preconditions under `H` (e.g. a zkVM SHA-256 precompile hasher), and
/// return the public [`CutTransitionJournal`].
pub fn verify_cut_transition_wire_with<H: RuleHasher<Digest = [u8; 32]>>(
    witness_wire_bytes: &[u8],
    cfg: &ChunkTreeConfig,
) -> Result<CutTransitionJournal<[u8; 32]>, RuleError> {
    verify_cut_transition_wire_with_rule::<H, _>(witness_wire_bytes, cfg, |_| true)
}

/// One-line zero-serde `#![no_std]` zkVM guest entrypoint enforcing an application-specific
/// predicate `rule` over the authenticated [`CutTransitionWitness`] before returning the journal.
pub fn verify_cut_transition_wire_with_rule<H: RuleHasher<Digest = [u8; 32]>, F>(
    witness_wire_bytes: &[u8],
    cfg: &ChunkTreeConfig,
    rule: F,
) -> Result<CutTransitionJournal<[u8; 32]>, RuleError>
where
    F: FnOnce(&CutTransitionWitness<[u8; 32]>) -> bool,
{
    let decoded = decode_cut_transition_witness(witness_wire_bytes)?;
    let converted = convert_cut_transition_witness_for(&decoded, H::ALGORITHM_ID)?;
    verify_cut_transition_with_rule::<H, _>(&converted, cfg, rule)
}

pub fn encode_proof_envelope(envelope: &ProofEnvelope<TreeHash>) -> Vec<u8> {
    let mut out = Vec::new();
    write_uint32_implicit(1, PROOF_WIRE_FORMAT_VERSION, &mut out);
    match envelope {
        ProofEnvelope::Field(p) => write_submessage(2, |b| encode_field_proof_into(p, b), &mut out),
        ProofEnvelope::ByteRange(p) => {
            write_submessage(3, |b| encode_byte_range_proof_into(p, b), &mut out)
        }
        ProofEnvelope::FieldByteRange(p) => {
            write_submessage(4, |b| encode_field_byte_range_proof_into(p, b), &mut out)
        }
        ProofEnvelope::Collection(p) => {
            write_submessage(5, |b| encode_collection_proof_into(p, b), &mut out)
        }
        ProofEnvelope::KeyedMapInclusion(p) => {
            write_submessage(6, |b| encode_keyed_map_inclusion_into(p, b), &mut out)
        }
        ProofEnvelope::KeyedMapAbsence(p) => {
            write_submessage(7, |b| encode_keyed_map_absence_into(p, b), &mut out)
        }
        ProofEnvelope::MapFieldAbsence(p) => {
            write_submessage(8, |b| encode_map_field_absence_into(p, b), &mut out)
        }
        ProofEnvelope::CutWindowedWashout(p) => {
            write_submessage(9, |b| encode_cut_windowed_washout_into(p, b), &mut out)
        }
        ProofEnvelope::CutTransition(w) => {
            write_submessage(10, |b| encode_cut_transition_witness_into(w, b), &mut out)
        }
    }
    out
}

pub fn decode_proof_envelope(mut cur: &[u8]) -> Result<ProofEnvelope<TreeHash>, RuleError> {
    let mut last = 0u32;
    let mut version = 0u32;
    let mut proof: Option<ProofEnvelope<TreeHash>> = None;
    while !cur.is_empty() {
        let (field, wt) = read_tag(&mut cur)?;
        check_singular_order(&mut last, field)?;
        match field {
            1 => {
                expect_wt(wt, WT_VARINT)?;
                version = read_u32_varint(&mut cur)?;
            }
            2..=10 => {
                if proof.is_some() {
                    return Err(RuleError::InvalidCollectionShape);
                }
                expect_wt(wt, WT_LEN)?;
                let raw = read_len_slice(&mut cur)?;
                proof = Some(match field {
                    2 => ProofEnvelope::Field(decode_field_proof_slice(raw)?),
                    3 => ProofEnvelope::ByteRange(decode_byte_range_proof_slice(raw)?),
                    4 => ProofEnvelope::FieldByteRange(decode_field_byte_range_proof_slice(raw)?),
                    5 => ProofEnvelope::Collection(decode_collection_proof_slice(raw)?),
                    6 => ProofEnvelope::KeyedMapInclusion(decode_keyed_map_inclusion_slice(raw)?),
                    7 => ProofEnvelope::KeyedMapAbsence(decode_keyed_map_absence_slice(raw)?),
                    8 => ProofEnvelope::MapFieldAbsence(decode_map_field_absence_slice(raw)?),
                    9 => ProofEnvelope::CutWindowedWashout(decode_cut_windowed_washout_slice(raw)?),
                    10 => ProofEnvelope::CutTransition(decode_cut_transition_witness_slice(raw)?),
                    _ => unreachable!(),
                });
            }
            other => return Err(RuleError::InvalidFieldNumber(other)),
        }
    }
    if version != PROOF_WIRE_FORMAT_VERSION {
        return Err(RuleError::UnsupportedFormatVersion {
            version: version.min(255) as u8,
        });
    }
    proof.ok_or(RuleError::UnexpectedEof)
}

// ---------------------------------------------------------------------------
// Ergonomic Inherent Methods on Proof Types
// ---------------------------------------------------------------------------

impl FieldProof<TreeHash> {
    /// Encode this proof in canonical `protoarc.FieldProof` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_field_proof(self)
    }

    /// Decode canonical `protoarc.FieldProof` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_field_proof(bytes)
    }
}

impl ByteRangeProof<TreeHash> {
    /// Encode this proof in canonical `protoarc.ByteRangeProof` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_byte_range_proof(self)
    }

    /// Decode canonical `protoarc.ByteRangeProof` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_byte_range_proof(bytes)
    }
}

impl FieldByteRangeProof<TreeHash> {
    /// Encode this proof in canonical `protoarc.FieldByteRangeProof` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_field_byte_range_proof(self)
    }

    /// Decode canonical `protoarc.FieldByteRangeProof` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_field_byte_range_proof(bytes)
    }
}

impl CollectionProof<TreeHash> {
    /// Encode this proof in canonical `protoarc.CollectionProof` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_collection_proof(self)
    }

    /// Decode canonical `protoarc.CollectionProof` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_collection_proof(bytes)
    }
}

impl KeyedMapInclusionProof<TreeHash> {
    /// Encode this proof in canonical `protoarc.KeyedMapInclusionProof` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_keyed_map_inclusion_proof(self)
    }

    /// Decode canonical `protoarc.KeyedMapInclusionProof` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_keyed_map_inclusion_proof(bytes)
    }
}

impl KeyedMapAbsenceProof<TreeHash> {
    /// Encode this proof in canonical `protoarc.KeyedMapAbsenceProof` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_keyed_map_absence_proof(self)
    }

    /// Decode canonical `protoarc.KeyedMapAbsenceProof` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_keyed_map_absence_proof(bytes)
    }
}

impl MapFieldAbsenceProof<TreeHash> {
    /// Encode this proof in canonical `protoarc.MapFieldAbsenceProof` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_map_field_absence_proof(self)
    }

    /// Decode canonical `protoarc.MapFieldAbsenceProof` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_map_field_absence_proof(bytes)
    }
}

impl CutCommitment<TreeHash> {
    /// Encode this Cut commitment in canonical `protoarc.CutCommitment` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_cut_commitment(self)
    }

    /// Decode canonical `protoarc.CutCommitment` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_cut_commitment(bytes)
    }
}

impl CutWindowedWashoutProof<TreeHash> {
    /// Encode this proof in canonical `protoarc.CutWindowedWashoutProof` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_cut_windowed_washout_proof(self)
    }

    /// Decode canonical `protoarc.CutWindowedWashoutProof` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_cut_windowed_washout_proof(bytes)
    }
}

impl KeyedMapUpdateWitness<TreeHash> {
    /// Encode this witness in canonical `protoarc.KeyedMapUpdateWitness` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_keyed_map_update_witness(self)
    }

    /// Decode canonical `protoarc.KeyedMapUpdateWitness` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_keyed_map_update_witness(bytes)
    }
}

impl WitnessNode<TreeHash> {
    /// Encode this batched transition witness in canonical `protoarc.WitnessNode` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_witness_node(self)
    }

    /// Decode canonical `protoarc.WitnessNode` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_witness_node(bytes)
    }
}

impl CutTransitionWitness<TreeHash> {
    /// Encode this Cut transition witness in canonical `protoarc.CutTransitionWitness` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_cut_transition_witness(self)
    }

    /// Decode canonical `protoarc.CutTransitionWitness` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_cut_transition_witness(bytes)
    }
}

impl CutTransitionJournal<TreeHash> {
    /// Encode this Cut transition journal in canonical `protoarc.CutTransitionJournal` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_cut_transition_journal(self)
    }

    /// Decode canonical `protoarc.CutTransitionJournal` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_cut_transition_journal(bytes)
    }
}

impl ProofEnvelope<TreeHash> {
    /// Encode this envelope in canonical `protoarc.ProofEnvelope` wire bytes.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        encode_proof_envelope(self)
    }

    /// Decode canonical `protoarc.ProofEnvelope` wire bytes.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RuleError> {
        decode_proof_envelope(bytes)
    }
}
