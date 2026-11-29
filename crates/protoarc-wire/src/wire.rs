use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use buffa::encoding::encode_varint;
use buffa_descriptor::generated::descriptor::FeatureSet;
use buffa_descriptor::generated::descriptor::feature_set::FieldPresence;
use buffa_reflect::{FieldDescriptor, Kind, MessageDescriptor};
use bytes::Bytes;
use thiserror::Error;

use protoarc_rule::{
    ChunkTreeConfig, FieldVisitor, HasherAlg, MapEntryVisitor, MapKey, MapKeyRef, MapView,
    NodeKind, NodeView, RedactionMode, RepeatedView, RuleError, Scalar, Sha256Alg, TreeHash,
    UnknownField, UnknownVisitor, ValueVisitor, WireType, hash_node_dyn,
};
use protoarc_tree::{FieldValue, NodeRef, ProtoArc, ProtoNode, provisional_chunk_config};

use crate::scheme::{EncodingScheme, SchemeError};

/// Maximum message nesting depth during wire decoding/validation.
pub(crate) const MAX_WIRE_DEPTH: usize = 100;

/// Errors during protobuf wire decoding/encoding.
#[non_exhaustive]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("unexpected end of input")]
    UnexpectedEof,
    #[error("varint overflow")]
    VarintOverflow,
    #[error("invalid field number {0}")]
    InvalidFieldNumber(u64),
    #[error("unsupported wire type {0}")]
    UnsupportedWireType(u8),
    #[error("wire type mismatch for field {field_number}: expected {expected:?}, got {actual:?}")]
    WireTypeMismatch {
        field_number: u32,
        expected: WireType,
        actual: WireType,
    },
    #[error("invalid UTF-8 in string field")]
    InvalidUtf8,
    #[error("unknown field {entry_field_number} inside map entry for field {field_number}")]
    UnknownFieldInMapEntry {
        field_number: u32,
        entry_field_number: u32,
    },
    #[error("wire recursion depth limit ({0}) exceeded")]
    MaxDepthExceeded(usize),
    #[error("malformed protobuf wire data: {0}")]
    Malformed(String),
    #[error("cannot encode cold node without hydration")]
    ColdNodeCannotEncode,
    #[error("to_wire_raw only supports unknown-only raw ProtoArcs (found {0} known fields)")]
    RawEncodeHasKnownFields(usize),
    #[error("encoding scheme check failed: {0}")]
    Scheme(#[from] SchemeError),
    #[error("tree-hash rule error: {0}")]
    Rule(#[from] RuleError),
    #[error("tree error: {0}")]
    Arc(#[from] protoarc_tree::ArcError),
}

/// Validation mode for the single-pass descriptor-guided wire decoder and one-pass rooter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeMode {
    Exact,
    Canonical,
    CosmosAdr027,
}

/// Descriptor-guided protobuf wire decoding into an arc of redaction `mode`.
pub fn from_wire(
    desc: &MessageDescriptor,
    bytes: &[u8],
    redaction: RedactionMode,
) -> Result<ProtoArc, WireError> {
    let node = decode_message(desc, bytes, 0, DecodeMode::Exact, 0)?;
    in_mode(ProtoArc::from_node(Arc::new(node)), redaction)
}

/// Verify `bytes` against `scheme` for `desc`, then decode into a [`ProtoArc`] of redaction
/// `mode`.
pub fn from_wire_with_scheme(
    scheme: &dyn EncodingScheme,
    desc: &MessageDescriptor,
    bytes: &[u8],
    redaction: RedactionMode,
) -> Result<ProtoArc, WireError> {
    if let Some(mode) = builtin_mode_for_scheme(scheme) {
        let node = decode_message(desc, bytes, 0, mode, 0)?;
        return in_mode(ProtoArc::from_node(Arc::new(node)), redaction);
    }
    scheme.check(desc, bytes)?;
    from_wire(desc, bytes, redaction)
}

/// The decoder builds mode `NONE` nodes; an arc of another mode is rebuilt from them (the
/// decoded tree is all hot, so the rebuild cannot meet a cold value or a stub).
fn in_mode(arc: ProtoArc, redaction: RedactionMode) -> Result<ProtoArc, WireError> {
    Ok(arc.rebuilt_in(redaction)?)
}

/// Encode a [`ProtoArc`] into protobuf wire bytes according to `scheme` and `desc`.
pub fn to_wire_with_scheme(
    scheme: &dyn EncodingScheme,
    desc: &MessageDescriptor,
    arc: &ProtoArc,
) -> Result<Vec<u8>, WireError> {
    Ok(scheme.encode_node(desc, arc.root())?)
}

fn builtin_mode_for_scheme(scheme: &dyn EncodingScheme) -> Option<DecodeMode> {
    match (scheme.name(), scheme.version()) {
        ("protoarc.encoding.Exact", "1.0.0") => Some(DecodeMode::Exact),
        ("protoarc.encoding.Canonical", "1.0.0") => Some(DecodeMode::Canonical),
        ("protoarc.encoding.CosmosAdr027", "1.0.0") => Some(DecodeMode::CosmosAdr027),
        _ => None,
    }
}

/// Decode raw protobuf wire bytes **without** a schema descriptor: every field is captured
/// losslessly as an [`UnknownField`] in wire order so [`to_wire_raw`] round-trips them.
pub fn from_wire_raw(mut input: &[u8], redaction: RedactionMode) -> Result<ProtoArc, WireError> {
    let mut unknown = Vec::new();
    while !input.is_empty() {
        let (tag, _) = read_varint(&mut input)?;
        let field_number = parse_field_number(tag)?;
        let wire_type = parse_wire_type(tag)?;
        let payload = read_wire_payload(wire_type, &mut input)?;
        unknown.push(UnknownField {
            field_number,
            wire_type,
            raw_bytes: payload.to_vec(),
        });
    }
    Ok(ProtoArc::new(redaction, BTreeMap::new(), unknown))
}

/// Re-encode an unknown-only raw [`ProtoArc`] back into protobuf wire bytes.
pub fn to_wire_raw(arc: &ProtoArc) -> Result<Vec<u8>, WireError> {
    let node = arc.root();
    if !node.fields().is_empty() {
        return Err(WireError::RawEncodeHasKnownFields(node.fields().len()));
    }
    let mut out = Vec::new();
    encode_unknown_fields(node.unknown(), &mut out);
    Ok(out)
}

pub(crate) fn encode_unknown_fields(unknown: &[UnknownField], out: &mut Vec<u8>) {
    for u in unknown {
        encode_tag(u.field_number, u.wire_type, out);
        if u.wire_type == WireType::LengthDelimited {
            encode_varint(u.raw_bytes.len() as u64, out);
        }
        out.extend_from_slice(&u.raw_bytes);
    }
}

pub(crate) fn encode_tag(field_number: u32, wire_type: WireType, out: &mut Vec<u8>) {
    encode_varint(
        (u64::from(field_number) << 3) | u64::from(wire_type as u8),
        out,
    );
}

// ── One-pass raw-bytes + MessageDescriptor v3 root computation ──────────────

/// Compute the SHA-256 structural [`TreeHash`] of a redaction `mode` tree directly from raw
/// wire bytes and `desc` without allocating a `ProtoNode` tree (bit-exact with
/// `from_wire(desc, bytes, mode)?.tree_hash()`).
pub fn root_from_wire(
    desc: &MessageDescriptor,
    bytes: &[u8],
    redaction: RedactionMode,
) -> Result<TreeHash, WireError> {
    root_from_wire_with(
        desc,
        bytes,
        &Sha256Alg::new(),
        &provisional_chunk_config(),
        redaction,
    )
}

/// Compute the structural [`TreeHash`] of a redaction `mode` tree under `alg` and
/// `chunk_cfg` directly from raw wire bytes and `desc` without allocating a `ProtoNode` tree.
pub fn root_from_wire_with(
    desc: &MessageDescriptor,
    bytes: &[u8],
    alg: &dyn HasherAlg,
    chunk_cfg: &ChunkTreeConfig,
    redaction: RedactionMode,
) -> Result<TreeHash, WireError> {
    let mut roots = roots_from_wire(desc, bytes, &[alg], chunk_cfg, redaction)?;
    Ok(roots.pop().expect("single algorithm root"))
}

/// Compute one structural [`TreeHash`] of a redaction `mode` tree per algorithm in `algs`
/// in a single wire scan without allocating a `ProtoNode` tree.
pub fn roots_from_wire(
    desc: &MessageDescriptor,
    bytes: &[u8],
    algs: &[&dyn HasherAlg],
    chunk_cfg: &ChunkTreeConfig,
    redaction: RedactionMode,
) -> Result<Vec<TreeHash>, WireError> {
    chunk_cfg.validate()?;
    if algs.is_empty() {
        return Ok(Vec::new());
    }
    hash_wire_slices(
        desc,
        &[bytes],
        0,
        DecodeMode::Exact,
        algs,
        chunk_cfg,
        redaction,
        0,
    )
}

/// Verify `bytes` against `scheme` and compute one [`TreeHash`] per algorithm in `algs`
/// without allocating a `ProtoNode` tree.
pub fn root_from_wire_with_scheme(
    scheme: &dyn EncodingScheme,
    desc: &MessageDescriptor,
    bytes: &[u8],
    algs: &[&dyn HasherAlg],
    chunk_cfg: &ChunkTreeConfig,
    redaction: RedactionMode,
) -> Result<Vec<TreeHash>, WireError> {
    chunk_cfg.validate()?;
    if let Some(mode) = builtin_mode_for_scheme(scheme) {
        if algs.is_empty() {
            // Still validate wire conformance even if caller asks for 0 roots.
            validate_message_wire(desc, bytes, mode)?;
            return Ok(Vec::new());
        }
        return hash_wire_slices(desc, &[bytes], 0, mode, algs, chunk_cfg, redaction, 0);
    }
    scheme.check(desc, bytes)?;
    roots_from_wire(desc, bytes, algs, chunk_cfg, redaction)
}

enum ScannedField<'a> {
    Scalar(Scalar),
    Bytes(&'a [u8]),
    String(&'a str),
    Message {
        desc: MessageDescriptor,
        slices: Vec<(&'a [u8], usize)>,
    },
    RepeatedScalar(Vec<Scalar>),
    RepeatedBytes(Vec<&'a [u8]>),
    RepeatedString(Vec<&'a str>),
    RepeatedMessage {
        desc: MessageDescriptor,
        items: Vec<(&'a [u8], usize)>,
    },
    Map {
        val_desc: Option<MessageDescriptor>,
        entries: BTreeMap<MapKeyRef<'a>, ScannedMapVal<'a>>,
    },
}

enum ScannedMapVal<'a> {
    Scalar(Scalar),
    Bytes(&'a [u8]),
    String(&'a str),
    Message { slices: Vec<(&'a [u8], usize)> },
}

enum HashedWireField<'a> {
    Scalar(Scalar),
    Bytes(&'a [u8]),
    String(&'a str),
    Message(Vec<TreeHash>),
    RepeatedScalar(Vec<Scalar>),
    RepeatedBytes(Vec<&'a [u8]>),
    RepeatedString(Vec<&'a str>),
    RepeatedMessage(Vec<Vec<TreeHash>>),
    Map(BTreeMap<MapKeyRef<'a>, HashedWireMapVal<'a>>),
}

enum HashedWireMapVal<'a> {
    Scalar(Scalar),
    Bytes(&'a [u8]),
    String(&'a str),
    Message(Vec<TreeHash>),
}

/// Zero-copy [`NodeView`] over borrowed `&'a [u8]` wire slices and pre-resolved child digests.
struct WireMessageView<'a> {
    fields: &'a BTreeMap<u32, HashedWireField<'a>>,
    unknowns: &'a [(u32, WireType, &'a [u8])],
    alg_idx: usize,
}

impl<'a> NodeView<TreeHash> for WireMessageView<'a> {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }

    fn field_count(&self) -> usize {
        self.fields.len()
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (&field_number, f) in self.fields {
            match f {
                HashedWireField::Scalar(s) => visitor.visit_scalar(field_number, *s)?,
                HashedWireField::Bytes(b) => visitor.visit_bytes(field_number, b)?,
                HashedWireField::String(s) => visitor.visit_string(field_number, s)?,
                HashedWireField::Message(hashes) => {
                    visitor.visit_message_digest(field_number, hashes[self.alg_idx])?;
                }
                HashedWireField::RepeatedScalar(items) => {
                    visitor.visit_repeated(field_number, &WireRepScalar(items))?;
                }
                HashedWireField::RepeatedBytes(items) => {
                    visitor.visit_repeated(field_number, &WireRepBytes(items))?;
                }
                HashedWireField::RepeatedString(items) => {
                    visitor.visit_repeated(field_number, &WireRepString(items))?;
                }
                HashedWireField::RepeatedMessage(items) => {
                    visitor.visit_repeated(
                        field_number,
                        &WireRepMessage {
                            items,
                            alg_idx: self.alg_idx,
                        },
                    )?;
                }
                HashedWireField::Map(entries) => {
                    visitor.visit_map(
                        field_number,
                        &WireMapView {
                            entries,
                            alg_idx: self.alg_idx,
                        },
                    )?;
                }
            }
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        self.unknowns.len()
    }

    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for &(num, wt, raw) in self.unknowns {
            visitor.visit_unknown(num, wt, raw)?;
        }
        Ok(())
    }
}

struct WireRepScalar<'a>(&'a [Scalar]);
struct WireRepBytes<'a>(&'a [&'a [u8]]);
struct WireRepString<'a>(&'a [&'a str]);
struct WireRepMessage<'a> {
    items: &'a [Vec<TreeHash>],
    alg_idx: usize,
}
struct WireMapView<'a> {
    entries: &'a BTreeMap<MapKeyRef<'a>, HashedWireMapVal<'a>>,
    alg_idx: usize,
}

impl RepeatedView<TreeHash> for WireRepScalar<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_items<V: ValueVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for &s in self.0 {
            visitor.visit_scalar(s)?;
        }
        Ok(())
    }
}

impl RepeatedView<TreeHash> for WireRepBytes<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_items<V: ValueVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for &b in self.0 {
            visitor.visit_bytes(b)?;
        }
        Ok(())
    }
}

impl RepeatedView<TreeHash> for WireRepString<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_items<V: ValueVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for &s in self.0 {
            visitor.visit_string(s)?;
        }
        Ok(())
    }
}

impl RepeatedView<TreeHash> for WireRepMessage<'_> {
    fn len(&self) -> usize {
        self.items.len()
    }

    fn visit_items<V: ValueVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for hashes in self.items {
            visitor.visit_message_digest(hashes[self.alg_idx])?;
        }
        Ok(())
    }
}

impl MapView<TreeHash> for WireMapView<'_> {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn visit_entries<V: MapEntryVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (&k, v) in self.entries {
            visitor.begin_entry(k)?;
            match v {
                HashedWireMapVal::Scalar(s) => visitor.visit_scalar(*s)?,
                HashedWireMapVal::Bytes(b) => visitor.visit_bytes(b)?,
                HashedWireMapVal::String(s) => visitor.visit_string(s)?,
                HashedWireMapVal::Message(hashes) => {
                    visitor.visit_message_digest(hashes[self.alg_idx])?;
                }
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_wire_slices<'a>(
    desc: &MessageDescriptor,
    slices: &[&'a [u8]],
    base_offset: usize,
    mode: DecodeMode,
    algs: &[&dyn HasherAlg],
    chunk_cfg: &ChunkTreeConfig,
    redaction: RedactionMode,
    depth: usize,
) -> Result<Vec<TreeHash>, WireError> {
    let slice_pairs: Vec<(&'a [u8], usize)> = slices.iter().map(|&s| (s, base_offset)).collect();
    hash_wire_slice_pairs(desc, &slice_pairs, mode, algs, chunk_cfg, redaction, depth)
}

fn hash_wire_slice_pairs(
    desc: &MessageDescriptor,
    slices: &[(&[u8], usize)],
    mode: DecodeMode,
    algs: &[&dyn HasherAlg],
    chunk_cfg: &ChunkTreeConfig,
    redaction: RedactionMode,
    depth: usize,
) -> Result<Vec<TreeHash>, WireError> {
    let (scanned_fields, unknowns) = scan_wire_slices(desc, slices, mode, depth)?;

    let mut hashed_fields = BTreeMap::new();
    for (num, sf) in scanned_fields {
        match sf {
            ScannedField::Scalar(s) => {
                hashed_fields.insert(num, HashedWireField::Scalar(s));
            }
            ScannedField::Bytes(b) => {
                hashed_fields.insert(num, HashedWireField::Bytes(b));
            }
            ScannedField::String(s) => {
                hashed_fields.insert(num, HashedWireField::String(s));
            }
            ScannedField::Message {
                desc: sub_desc,
                slices: sub_slices,
            } => {
                let child_hashes = hash_wire_slice_pairs(
                    &sub_desc,
                    &sub_slices,
                    mode,
                    algs,
                    chunk_cfg,
                    redaction,
                    depth + 1,
                )?;
                hashed_fields.insert(num, HashedWireField::Message(child_hashes));
            }
            ScannedField::RepeatedScalar(items) => {
                if !items.is_empty() {
                    hashed_fields.insert(num, HashedWireField::RepeatedScalar(items));
                }
            }
            ScannedField::RepeatedBytes(items) => {
                if !items.is_empty() {
                    hashed_fields.insert(num, HashedWireField::RepeatedBytes(items));
                }
            }
            ScannedField::RepeatedString(items) => {
                if !items.is_empty() {
                    hashed_fields.insert(num, HashedWireField::RepeatedString(items));
                }
            }
            ScannedField::RepeatedMessage {
                desc: sub_desc,
                items,
            } => {
                if !items.is_empty() {
                    let mut out = Vec::with_capacity(items.len());
                    for (item_slice, item_offset) in items {
                        out.push(hash_wire_slice_pairs(
                            &sub_desc,
                            &[(item_slice, item_offset)],
                            mode,
                            algs,
                            chunk_cfg,
                            redaction,
                            depth + 1,
                        )?);
                    }
                    hashed_fields.insert(num, HashedWireField::RepeatedMessage(out));
                }
            }
            ScannedField::Map {
                val_desc, entries, ..
            } => {
                if !entries.is_empty() {
                    let mut out = BTreeMap::new();
                    for (k, v) in entries {
                        let hv = match v {
                            ScannedMapVal::Scalar(s) => HashedWireMapVal::Scalar(s),
                            ScannedMapVal::Bytes(b) => HashedWireMapVal::Bytes(b),
                            ScannedMapVal::String(s) => HashedWireMapVal::String(s),
                            ScannedMapVal::Message { slices: sub_slices } => {
                                let sub_desc = val_desc.as_ref().expect("map message desc");
                                let hashes = if sub_slices.is_empty() {
                                    hash_wire_slice_pairs(
                                        sub_desc,
                                        &[(&[], 0)],
                                        mode,
                                        algs,
                                        chunk_cfg,
                                        redaction,
                                        depth + 1,
                                    )?
                                } else {
                                    hash_wire_slice_pairs(
                                        sub_desc,
                                        &sub_slices,
                                        mode,
                                        algs,
                                        chunk_cfg,
                                        redaction,
                                        depth + 2,
                                    )?
                                };
                                HashedWireMapVal::Message(hashes)
                            }
                        };
                        out.insert(k, hv);
                    }
                    hashed_fields.insert(num, HashedWireField::Map(out));
                }
            }
        }
    }

    let mut roots = Vec::with_capacity(algs.len());
    for (alg_idx, &alg) in algs.iter().enumerate() {
        let view = WireMessageView {
            fields: &hashed_fields,
            unknowns: &unknowns,
            alg_idx,
        };
        roots.push(hash_node_dyn(alg, chunk_cfg, redaction, &view)?);
    }
    Ok(roots)
}

fn validate_wire_slices(
    desc: &MessageDescriptor,
    slices: &[(&[u8], usize)],
    mode: DecodeMode,
    depth: usize,
) -> Result<(), WireError> {
    let (fields, _) = scan_wire_slices(desc, slices, mode, depth)?;
    for (_, sf) in fields {
        match sf {
            ScannedField::Message {
                desc: sub_desc,
                slices: sub_slices,
            } => {
                validate_wire_slices(&sub_desc, &sub_slices, mode, depth + 1)?;
            }
            ScannedField::RepeatedMessage {
                desc: sub_desc,
                items,
            } => {
                for (item_slice, item_offset) in items {
                    validate_wire_slices(&sub_desc, &[(item_slice, item_offset)], mode, depth + 1)?;
                }
            }
            ScannedField::Map {
                val_desc: Some(sub_desc),
                entries,
                ..
            } => {
                for (_, v) in entries {
                    if let ScannedMapVal::Message { slices: sub_slices } = v
                        && !sub_slices.is_empty()
                    {
                        validate_wire_slices(&sub_desc, &sub_slices, mode, depth + 2)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[allow(clippy::type_complexity)]
fn scan_wire_slices<'a>(
    desc: &MessageDescriptor,
    slices: &[(&'a [u8], usize)],
    mode: DecodeMode,
    depth: usize,
) -> Result<
    (
        BTreeMap<u32, ScannedField<'a>>,
        Vec<(u32, WireType, &'a [u8])>,
    ),
    WireError,
> {
    if depth > MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded(MAX_WIRE_DEPTH));
    }

    let strict = mode != DecodeMode::Exact;
    let mut fields: BTreeMap<u32, ScannedField<'a>> = BTreeMap::new();
    let mut unknowns: Vec<(u32, WireType, &'a [u8])> = Vec::new();
    let mut oneofs: BTreeMap<i32, u32> = BTreeMap::new();

    for &(bytes, base_offset) in slices {
        let mut cursor = bytes;
        let mut last_field_number: Option<u32> = None;
        let mut seen_fields: BTreeSet<u32> = BTreeSet::new();
        let mut last_map_keys: BTreeMap<u32, MapKeyRef<'a>> = BTreeMap::new();

        while !cursor.is_empty() {
            let record_offset = base_offset + (bytes.len() - cursor.len());
            let (tag, tag_len) = read_varint(&mut cursor)?;
            if strict && tag_len != minimal_varint_len(tag) {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 2,
                    detail: format!("non-minimal tag varint ({tag_len} bytes)"),
                }));
            }

            let field_number = parse_field_number(tag)?;
            let wire_type = parse_wire_type(tag)?;

            let Some(field) = desc.get_field_by_number(field_number) else {
                if strict {
                    return Err(WireError::Scheme(SchemeError::UnknownField {
                        field_number,
                    }));
                }
                let payload = read_wire_payload(wire_type, &mut cursor)?;
                unknowns.push((field_number, wire_type, payload));
                continue;
            };

            if mode == DecodeMode::CosmosAdr027 && field.is_map() {
                return Err(WireError::Scheme(SchemeError::Unsupported(
                    "Cosmos ADR-027 rejects map fields".into(),
                )));
            }

            if strict {
                let repeatable = field.is_map() || (field.is_list() && !field.is_packable());
                if let Some(prev) = last_field_number {
                    if field_number < prev {
                        return Err(WireError::Scheme(SchemeError::NonCanonical {
                            offset: record_offset,
                            rule: 1,
                            detail: format!(
                                "field {field_number} appears after higher field {prev}"
                            ),
                        }));
                    }
                    if field_number == prev && !repeatable {
                        return Err(WireError::Scheme(SchemeError::NonCanonical {
                            offset: record_offset,
                            rule: 1,
                            detail: if field.is_list() {
                                format!("duplicate packed repeated field {field_number}")
                            } else {
                                format!("duplicate singular field {field_number}")
                            },
                        }));
                    }
                }
                if !repeatable && !seen_fields.insert(field_number) {
                    return Err(WireError::Scheme(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 1,
                        detail: format!("duplicate singular field {field_number}"),
                    }));
                }
                if repeatable
                    && last_field_number != Some(field_number)
                    && !seen_fields.insert(field_number)
                {
                    return Err(WireError::Scheme(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 1,
                        detail: format!("non-consecutive repeated field {field_number}"),
                    }));
                }
                last_field_number = Some(field_number);
            }

            if let Some(oneof) = field.containing_oneof()
                && !oneof.is_synthetic()
            {
                let oneof_idx = field.descriptor_proto().oneof_index.unwrap_or(0);
                if let Some(&prev_member) = oneofs.get(&oneof_idx)
                    && prev_member != field_number
                {
                    if strict {
                        return Err(WireError::Scheme(SchemeError::NonCanonical {
                            offset: record_offset,
                            rule: 6,
                            detail: format!(
                                "oneof `{}` has multiple members on wire ({prev_member} and {field_number})",
                                oneof.name()
                            ),
                        }));
                    }
                    if let Some(ScannedField::Message {
                        desc: ev_desc,
                        slices: ev_slices,
                    }) = fields.remove(&prev_member)
                    {
                        validate_wire_slices(&ev_desc, &ev_slices, mode, depth + 1)?;
                    }
                }
                oneofs.insert(oneof_idx, field_number);
            }

            // Map field
            if field.is_map() {
                if wire_type != WireType::LengthDelimited {
                    return Err(WireError::WireTypeMismatch {
                        field_number,
                        expected: WireType::LengthDelimited,
                        actual: wire_type,
                    });
                }
                let (payload, payload_offset) =
                    read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
                let Kind::Message(entry_desc) = field.kind() else {
                    return Err(WireError::Malformed(format!(
                        "map field {field_number} lacks entry descriptor"
                    )));
                };
                let val_desc = entry_desc
                    .get_field_by_number(2)
                    .and_then(|f| match f.kind() {
                        Kind::Message(d) => Some(d),
                        _ => None,
                    });
                let (key, val) = scan_map_entry(
                    field_number,
                    &entry_desc,
                    payload,
                    payload_offset,
                    record_offset,
                    mode,
                    depth + 1,
                )?;

                let entry = fields
                    .entry(field_number)
                    .or_insert_with(|| ScannedField::Map {
                        val_desc: val_desc.clone(),
                        entries: BTreeMap::new(),
                    });
                let ScannedField::Map { entries, .. } = entry else {
                    unreachable!()
                };

                if strict {
                    if let Some(&prev_key) = last_map_keys.get(&field_number) {
                        if key == prev_key || entries.contains_key(&key) {
                            return Err(WireError::Scheme(SchemeError::NonCanonical {
                                offset: record_offset,
                                rule: 5,
                                detail: format!("duplicate map key in field {field_number}"),
                            }));
                        }
                        if key < prev_key {
                            return Err(WireError::Scheme(SchemeError::NonCanonical {
                                offset: record_offset,
                                rule: 5,
                                detail: format!(
                                    "map entries in field {field_number} are not sorted by key"
                                ),
                            }));
                        }
                    }
                    last_map_keys.insert(field_number, key);
                }
                if let Some(ScannedMapVal::Message { slices: old_slices }) =
                    entries.insert(key, val)
                    && let Some(ref vd) = val_desc
                    && !old_slices.is_empty()
                {
                    validate_wire_slices(vd, &old_slices, mode, depth + 2)?;
                }
                continue;
            }

            // Repeated field
            if field.is_list() {
                let kind = field.kind();
                if field.is_packable() && wire_type == WireType::LengthDelimited {
                    let (payload, payload_offset) =
                        read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
                    if strict && payload.is_empty() {
                        return Err(WireError::Scheme(SchemeError::NonCanonical {
                            offset: record_offset,
                            rule: 3,
                            detail: format!(
                                "empty packed repeated field {field_number} must be omitted"
                            ),
                        }));
                    }
                    let entry = fields
                        .entry(field_number)
                        .or_insert_with(|| ScannedField::RepeatedScalar(Vec::new()));
                    let ScannedField::RepeatedScalar(list) = entry else {
                        unreachable!()
                    };
                    scan_packed_scalars(&kind, payload, payload_offset, strict, list)?;
                    continue;
                }

                let expected_wt = wire_type_for_kind(&kind)?;
                if wire_type != expected_wt {
                    return Err(WireError::WireTypeMismatch {
                        field_number,
                        expected: expected_wt,
                        actual: wire_type,
                    });
                }
                if strict && field.is_packable() {
                    return Err(WireError::Scheme(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 3,
                        detail: format!("repeated packable field {field_number} is unpacked"),
                    }));
                }

                match kind {
                    Kind::String => {
                        let (payload, _) =
                            read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
                        let s = std::str::from_utf8(payload).map_err(|_| WireError::InvalidUtf8)?;
                        let entry = fields
                            .entry(field_number)
                            .or_insert_with(|| ScannedField::RepeatedString(Vec::new()));
                        let ScannedField::RepeatedString(list) = entry else {
                            unreachable!()
                        };
                        list.push(s);
                    }
                    Kind::Bytes => {
                        let (payload, _) =
                            read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
                        let entry = fields
                            .entry(field_number)
                            .or_insert_with(|| ScannedField::RepeatedBytes(Vec::new()));
                        let ScannedField::RepeatedBytes(list) = entry else {
                            unreachable!()
                        };
                        list.push(payload);
                    }
                    Kind::Message(sub_desc) => {
                        let (payload, payload_offset) =
                            read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
                        if depth + 1 > MAX_WIRE_DEPTH {
                            return Err(WireError::MaxDepthExceeded(MAX_WIRE_DEPTH));
                        }
                        let entry = fields.entry(field_number).or_insert_with(|| {
                            ScannedField::RepeatedMessage {
                                desc: sub_desc.clone(),
                                items: Vec::new(),
                            }
                        });
                        let ScannedField::RepeatedMessage { items, .. } = entry else {
                            unreachable!()
                        };
                        items.push((payload, payload_offset));
                    }
                    _ => {
                        let val_offset = base_offset + (bytes.len() - cursor.len());
                        let s = scan_scalar(&kind, wire_type, &mut cursor, val_offset, strict)?;
                        let entry = fields
                            .entry(field_number)
                            .or_insert_with(|| ScannedField::RepeatedScalar(Vec::new()));
                        let ScannedField::RepeatedScalar(list) = entry else {
                            unreachable!()
                        };
                        list.push(s);
                    }
                }
                continue;
            }

            // Singular field
            let kind = field.kind();
            let expected_wt = wire_type_for_kind(&kind)?;
            if wire_type != expected_wt {
                return Err(WireError::WireTypeMismatch {
                    field_number,
                    expected: expected_wt,
                    actual: wire_type,
                });
            }

            match kind {
                Kind::Message(sub_desc) => {
                    let (payload, payload_offset) =
                        read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
                    if depth + 1 > MAX_WIRE_DEPTH {
                        return Err(WireError::MaxDepthExceeded(MAX_WIRE_DEPTH));
                    }
                    match fields.get_mut(&field_number) {
                        Some(ScannedField::Message {
                            slices: existing, ..
                        }) => {
                            existing.push((payload, payload_offset));
                        }
                        _ => {
                            fields.insert(
                                field_number,
                                ScannedField::Message {
                                    desc: sub_desc,
                                    slices: vec![(payload, payload_offset)],
                                },
                            );
                        }
                    }
                }
                Kind::String => {
                    let (payload, _) =
                        read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
                    let s = std::str::from_utf8(payload).map_err(|_| WireError::InvalidUtf8)?;
                    let explicit = field_has_explicit_presence(&field);
                    if !explicit && s.is_empty() {
                        if strict {
                            return Err(WireError::Scheme(SchemeError::NonCanonical {
                                offset: record_offset,
                                rule: 4,
                                detail: format!(
                                    "implicit-presence field {field_number} written with default value"
                                ),
                            }));
                        }
                        fields.remove(&field_number);
                    } else {
                        fields.insert(field_number, ScannedField::String(s));
                    }
                }
                Kind::Bytes => {
                    let (payload, _) =
                        read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
                    let explicit = field_has_explicit_presence(&field);
                    if !explicit && payload.is_empty() {
                        if strict {
                            return Err(WireError::Scheme(SchemeError::NonCanonical {
                                offset: record_offset,
                                rule: 4,
                                detail: format!(
                                    "implicit-presence field {field_number} written with default value"
                                ),
                            }));
                        }
                        fields.remove(&field_number);
                    } else {
                        fields.insert(field_number, ScannedField::Bytes(payload));
                    }
                }
                _ => {
                    let val_offset = base_offset + (bytes.len() - cursor.len());
                    let s = scan_scalar(&kind, wire_type, &mut cursor, val_offset, strict)?;
                    let explicit = field_has_explicit_presence(&field);
                    if !explicit {
                        let is_def = match mode {
                            DecodeMode::CosmosAdr027 => is_cosmos_default_scalar(&s),
                            DecodeMode::Canonical | DecodeMode::Exact => s.is_default(),
                        };
                        if is_def {
                            if strict {
                                return Err(WireError::Scheme(SchemeError::NonCanonical {
                                    offset: record_offset,
                                    rule: 4,
                                    detail: format!(
                                        "implicit-presence field {field_number} written with default value"
                                    ),
                                }));
                            }
                            fields.remove(&field_number);
                            continue;
                        }
                    }
                    fields.insert(field_number, ScannedField::Scalar(s));
                }
            }
        }
    }

    Ok((fields, unknowns))
}

fn scan_packed_scalars(
    kind: &Kind,
    payload: &[u8],
    base_offset: usize,
    strict: bool,
    out: &mut Vec<Scalar>,
) -> Result<(), WireError> {
    let wt = wire_type_for_kind(kind)?;
    let mut cursor = payload;
    match wt {
        WireType::Varint => {
            while !cursor.is_empty() {
                let elem_offset = base_offset + (payload.len() - cursor.len());
                out.push(decode_varint_scalar(
                    kind,
                    &mut cursor,
                    elem_offset,
                    strict,
                )?);
            }
        }
        WireType::Fixed32 => {
            if !cursor.len().is_multiple_of(4) {
                return Err(WireError::UnexpectedEof);
            }
            while !cursor.is_empty() {
                out.push(decode_fixed32_scalar(kind, &mut cursor)?);
            }
        }
        WireType::Fixed64 => {
            if !cursor.len().is_multiple_of(8) {
                return Err(WireError::UnexpectedEof);
            }
            while !cursor.is_empty() {
                out.push(decode_fixed64_scalar(kind, &mut cursor)?);
            }
        }
        WireType::LengthDelimited => {
            return Err(WireError::Malformed(format!(
                "kind {kind:?} is not packable"
            )));
        }
        other => {
            return Err(WireError::UnsupportedWireType(other as u8));
        }
    }
    Ok(())
}

fn scan_scalar(
    kind: &Kind,
    wire_type: WireType,
    cursor: &mut &[u8],
    val_offset: usize,
    strict: bool,
) -> Result<Scalar, WireError> {
    match wire_type {
        WireType::Varint => decode_varint_scalar(kind, cursor, val_offset, strict),
        WireType::Fixed32 => decode_fixed32_scalar(kind, cursor),
        WireType::Fixed64 => decode_fixed64_scalar(kind, cursor),
        WireType::LengthDelimited => Err(WireError::Malformed(format!(
            "unexpected length-delimited wire type for scalar {kind:?}"
        ))),
        other => Err(WireError::UnsupportedWireType(other as u8)),
    }
}

fn scan_map_entry<'a>(
    map_field_number: u32,
    entry_desc: &MessageDescriptor,
    payload: &'a [u8],
    payload_offset: usize,
    record_offset: usize,
    mode: DecodeMode,
    depth: usize,
) -> Result<(MapKeyRef<'a>, ScannedMapVal<'a>), WireError> {
    if depth > MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded(MAX_WIRE_DEPTH));
    }
    let strict = mode != DecodeMode::Exact;
    let key_field = entry_desc
        .get_field_by_number(1)
        .ok_or_else(|| WireError::Malformed("map entry missing key field 1".into()))?;
    let val_field = entry_desc
        .get_field_by_number(2)
        .ok_or_else(|| WireError::Malformed("map entry missing value field 2".into()))?;
    let key_kind = key_field.kind();
    let val_kind = val_field.kind();

    let mut cursor = payload;
    let mut last_num: Option<u32> = None;
    let mut seen_key = false;
    let mut seen_val = false;
    let mut key_ref: Option<MapKeyRef<'a>> = None;
    let mut val_msg_slices: Vec<(&'a [u8], usize)> = Vec::new();
    let mut val_non_msg: Option<ScannedMapVal<'a>> = None;

    while !cursor.is_empty() {
        let entry_rec_offset = payload_offset + (payload.len() - cursor.len());
        let (tag, tag_len) = read_varint(&mut cursor)?;
        if strict && tag_len != minimal_varint_len(tag) {
            return Err(WireError::Scheme(SchemeError::NonCanonical {
                offset: entry_rec_offset,
                rule: 2,
                detail: format!("non-minimal tag varint ({tag_len} bytes)"),
            }));
        }
        let num = parse_field_number(tag)?;
        let wt = parse_wire_type(tag)?;

        if num != 1 && num != 2 {
            if strict {
                return Err(WireError::Scheme(SchemeError::UnknownField {
                    field_number: num,
                }));
            }
            return Err(WireError::UnknownFieldInMapEntry {
                field_number: map_field_number,
                entry_field_number: num,
            });
        }

        if strict && let Some(prev) = last_num {
            if num < prev {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: entry_rec_offset,
                    rule: 1,
                    detail: format!("field {num} appears after higher field {prev}"),
                }));
            }
            if num == prev {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: entry_rec_offset,
                    rule: 1,
                    detail: format!("duplicate singular field {num}"),
                }));
            }
        }
        last_num = Some(num);

        if num == 1 {
            let expected_wt = wire_type_for_kind(&key_kind)?;
            if wt != expected_wt {
                return Err(WireError::WireTypeMismatch {
                    field_number: 1,
                    expected: expected_wt,
                    actual: wt,
                });
            }
            seen_key = true;
            key_ref = Some(scan_map_key_ref(
                &key_kind,
                wt,
                &mut cursor,
                payload,
                payload_offset,
                strict,
            )?);
        } else {
            let expected_wt = wire_type_for_kind(&val_kind)?;
            if wt != expected_wt {
                return Err(WireError::WireTypeMismatch {
                    field_number: 2,
                    expected: expected_wt,
                    actual: wt,
                });
            }
            seen_val = true;
            match &val_kind {
                Kind::Message(_) => {
                    let (sub_payload, sub_offset) =
                        read_length_delimited(&mut cursor, payload, payload_offset, strict)?;
                    if depth + 1 > MAX_WIRE_DEPTH {
                        return Err(WireError::MaxDepthExceeded(MAX_WIRE_DEPTH));
                    }
                    val_msg_slices.push((sub_payload, sub_offset));
                }
                Kind::String => {
                    let (sub_payload, _) =
                        read_length_delimited(&mut cursor, payload, payload_offset, strict)?;
                    let s = std::str::from_utf8(sub_payload).map_err(|_| WireError::InvalidUtf8)?;
                    val_non_msg = Some(ScannedMapVal::String(s));
                }
                Kind::Bytes => {
                    let (sub_payload, _) =
                        read_length_delimited(&mut cursor, payload, payload_offset, strict)?;
                    val_non_msg = Some(ScannedMapVal::Bytes(sub_payload));
                }
                _ => {
                    let val_offset = payload_offset + (payload.len() - cursor.len());
                    let s = scan_scalar(&val_kind, wt, &mut cursor, val_offset, strict)?;
                    val_non_msg = Some(ScannedMapVal::Scalar(s));
                }
            }
        }
    }

    if mode == DecodeMode::Canonical && (!seen_key || !seen_val) {
        return Err(WireError::Scheme(SchemeError::NonCanonical {
            offset: record_offset,
            rule: 5,
            detail: "map entry must contain both key (field 1) and value (field 2)".into(),
        }));
    }

    let key = key_ref.unwrap_or_else(|| default_map_key_ref(&key_kind));
    let val = match val_kind {
        Kind::Message(_) => ScannedMapVal::Message {
            slices: val_msg_slices,
        },
        _ => val_non_msg.unwrap_or_else(|| default_scanned_map_val(&val_kind)),
    };

    Ok((key, val))
}

fn scan_map_key_ref<'a>(
    kind: &Kind,
    wt: WireType,
    cursor: &mut &'a [u8],
    full_buf: &[u8],
    base_offset: usize,
    strict: bool,
) -> Result<MapKeyRef<'a>, WireError> {
    if matches!(kind, Kind::String) {
        let (payload, _) = read_length_delimited(cursor, full_buf, base_offset, strict)?;
        let s = std::str::from_utf8(payload).map_err(|_| WireError::InvalidUtf8)?;
        return Ok(MapKeyRef::String(s));
    }
    let val_offset = base_offset + (full_buf.len() - cursor.len());
    let s = scan_scalar(kind, wt, cursor, val_offset, strict)?;
    match s {
        Scalar::Bool(b) => Ok(MapKeyRef::Bool(b)),
        Scalar::Int32(i) => Ok(MapKeyRef::Int(i64::from(i))),
        Scalar::Int64(i) => Ok(MapKeyRef::Int(i)),
        Scalar::Uint32(u) => Ok(MapKeyRef::Uint(u64::from(u))),
        Scalar::Uint64(u) => Ok(MapKeyRef::Uint(u)),
        _ => Err(WireError::Malformed("invalid map key type".into())),
    }
}

fn default_map_key_ref(kind: &Kind) -> MapKeyRef<'static> {
    match kind {
        Kind::Bool => MapKeyRef::Bool(false),
        Kind::Int32
        | Kind::Sint32
        | Kind::Sfixed32
        | Kind::Int64
        | Kind::Sint64
        | Kind::Sfixed64 => MapKeyRef::Int(0),
        Kind::Uint32 | Kind::Fixed32 | Kind::Uint64 | Kind::Fixed64 => MapKeyRef::Uint(0),
        Kind::String => MapKeyRef::String(""),
        _ => MapKeyRef::Uint(0),
    }
}

fn default_scanned_map_val(kind: &Kind) -> ScannedMapVal<'static> {
    match kind {
        Kind::Bool => ScannedMapVal::Scalar(Scalar::Bool(false)),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => ScannedMapVal::Scalar(Scalar::Int32(0)),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => ScannedMapVal::Scalar(Scalar::Int64(0)),
        Kind::Uint32 | Kind::Fixed32 => ScannedMapVal::Scalar(Scalar::Uint32(0)),
        Kind::Uint64 | Kind::Fixed64 => ScannedMapVal::Scalar(Scalar::Uint64(0)),
        Kind::Float => ScannedMapVal::Scalar(Scalar::Float(0.0)),
        Kind::Double => ScannedMapVal::Scalar(Scalar::Double(0.0)),
        Kind::Enum(_) => ScannedMapVal::Scalar(Scalar::Enum(0)),
        Kind::String => ScannedMapVal::String(""),
        Kind::Bytes => ScannedMapVal::Bytes(&[]),
        _ => ScannedMapVal::Bytes(&[]),
    }
}

// ── Shared varint / wire / descriptor helpers ───────────────────────────────

pub(crate) fn read_varint(input: &mut &[u8]) -> Result<(u64, usize), WireError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for byte_idx in 0..10 {
        let (&b, rest) = input.split_first().ok_or(WireError::UnexpectedEof)?;
        *input = rest;
        if byte_idx == 9 && b > 1 {
            return Err(WireError::VarintOverflow);
        }
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok((result, byte_idx + 1));
        }
        shift += 7;
    }
    Err(WireError::VarintOverflow)
}

#[inline]
pub(crate) fn minimal_varint_len(mut v: u64) -> usize {
    let mut len = 1;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

#[inline]
pub(crate) fn parse_field_number(tag: u64) -> Result<u32, WireError> {
    let raw = tag >> 3;
    if raw == 0 || raw > 0x1fff_ffff {
        return Err(WireError::InvalidFieldNumber(raw));
    }
    Ok(raw as u32)
}

#[inline]
pub(crate) fn parse_wire_type(tag: u64) -> Result<WireType, WireError> {
    let raw = (tag & 0x07) as u8;
    WireType::from_u8(raw).ok_or(WireError::UnsupportedWireType(raw))
}

pub(crate) fn read_wire_payload<'a>(
    wire_type: WireType,
    input: &mut &'a [u8],
) -> Result<&'a [u8], WireError> {
    match wire_type {
        WireType::Varint => {
            let start = *input;
            let _ = read_varint(input)?;
            let consumed = start.len() - input.len();
            Ok(&start[..consumed])
        }
        WireType::Fixed64 => {
            if input.len() < 8 {
                return Err(WireError::UnexpectedEof);
            }
            let (head, rest) = input.split_at(8);
            *input = rest;
            Ok(head)
        }
        WireType::Fixed32 => {
            if input.len() < 4 {
                return Err(WireError::UnexpectedEof);
            }
            let (head, rest) = input.split_at(4);
            *input = rest;
            Ok(head)
        }
        WireType::LengthDelimited => {
            let (len_u64, _) = read_varint(input)?;
            let len = usize::try_from(len_u64).map_err(|_| WireError::VarintOverflow)?;
            if input.len() < len {
                return Err(WireError::UnexpectedEof);
            }
            let (head, rest) = input.split_at(len);
            *input = rest;
            Ok(head)
        }
        other => Err(WireError::UnsupportedWireType(other as u8)),
    }
}

#[inline]
pub(crate) fn zigzag32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

#[inline]
pub(crate) fn zigzag64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
pub(crate) fn unzigzag32(v: u32) -> i32 {
    ((v >> 1) as i32) ^ -((v & 1) as i32)
}

#[inline]
pub(crate) fn unzigzag64(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

pub(crate) fn wire_type_for_kind(kind: &Kind) -> Result<WireType, WireError> {
    match kind {
        Kind::Bool
        | Kind::Int32
        | Kind::Int64
        | Kind::Uint32
        | Kind::Uint64
        | Kind::Sint32
        | Kind::Sint64
        | Kind::Enum(_) => Ok(WireType::Varint),
        Kind::Fixed64 | Kind::Sfixed64 | Kind::Double => Ok(WireType::Fixed64),
        Kind::Fixed32 | Kind::Sfixed32 | Kind::Float => Ok(WireType::Fixed32),
        Kind::String | Kind::Bytes | Kind::Message(_) => Ok(WireType::LengthDelimited),
        other => Err(WireError::Malformed(format!(
            "unsupported protobuf field kind {other:?}"
        ))),
    }
}

fn presence_from_features(features: Option<&FeatureSet>) -> Option<bool> {
    match features.and_then(|f| f.field_presence)? {
        FieldPresence::EXPLICIT | FieldPresence::LEGACY_REQUIRED => Some(true),
        FieldPresence::IMPLICIT => Some(false),
        FieldPresence::FIELD_PRESENCE_UNKNOWN => None,
    }
}

pub(crate) fn field_has_explicit_presence(field: &FieldDescriptor) -> bool {
    if field.is_list() || field.is_map() {
        return false;
    }
    if field.containing_oneof().is_some() || matches!(field.kind(), Kind::Message(_)) {
        return true;
    }
    let parent_msg = field.parent_message();
    let parent_file = parent_msg.parent_file();
    let field_feat = field
        .descriptor_proto()
        .options
        .as_option()
        .and_then(|o| o.features.as_option());
    let msg_feat = parent_msg
        .descriptor_proto()
        .options
        .as_option()
        .and_then(|o| o.features.as_option());
    let file_feat = parent_file
        .descriptor_proto()
        .options
        .as_option()
        .and_then(|o| o.features.as_option());

    presence_from_features(field_feat)
        .or_else(|| presence_from_features(msg_feat))
        .or_else(|| presence_from_features(file_feat))
        .unwrap_or_else(|| field.supports_presence())
}

// ── Single-pass descriptor-guided ProtoNode decoder & validator ─────────────

enum DecodedField {
    Value(FieldValue),
    Message(MessageAcc),
    Repeated(Vec<FieldValue>),
    Map(BTreeMap<MapKey, FieldValue>),
}

struct MessageAcc {
    desc: MessageDescriptor,
    fields: BTreeMap<u32, DecodedField>,
    unknown: Vec<UnknownField>,
    oneofs: BTreeMap<String, u32>,
}

impl MessageAcc {
    fn new(desc: MessageDescriptor) -> Self {
        Self {
            desc,
            fields: BTreeMap::new(),
            unknown: Vec::new(),
            oneofs: BTreeMap::new(),
        }
    }

    fn into_node(self) -> ProtoNode {
        let mut fields = BTreeMap::new();
        for (num, val) in self.fields {
            let Some(fd) = self.desc.get_field_by_number(num) else {
                continue;
            };
            match val {
                DecodedField::Value(fv) => {
                    if !field_has_explicit_presence(&fd) && is_canonical_default_value(&fv) {
                        continue;
                    }
                    fields.insert(num, fv);
                }
                DecodedField::Message(sub) => {
                    fields.insert(num, FieldValue::Message(NodeRef::hot(sub.into_node())));
                }
                DecodedField::Repeated(items) => {
                    if !items.is_empty() {
                        fields.insert(num, FieldValue::repeated(items));
                    }
                }
                DecodedField::Map(entries) => {
                    if !entries.is_empty() {
                        fields.insert(num, FieldValue::map(entries));
                    }
                }
            }
        }
        // Decoding builds mode NONE nodes; `from_wire` rebuilds them in the arc's mode.
        ProtoNode::new_with_kind(NodeKind::Message, RedactionMode::None, fields, self.unknown)
    }
}

pub(crate) fn is_canonical_default_value(v: &FieldValue) -> bool {
    match v {
        FieldValue::Scalar(s) => s.is_default(),
        FieldValue::Bytes(b) => b.is_empty(),
        FieldValue::String(s) => s.is_empty(),
        FieldValue::Repeated(items) => items.is_empty(),
        FieldValue::Map(entries) => entries.is_empty(),
        FieldValue::Message(_) | FieldValue::ColdBytes(_) | FieldValue::ColdString(_) => false,
        _ => false,
    }
}

pub(crate) fn is_cosmos_default_scalar(s: &Scalar) -> bool {
    match *s {
        Scalar::Float(v) => v == 0.0,
        Scalar::Double(v) => v == 0.0,
        other => other.is_default(),
    }
}

pub(crate) fn validate_message_wire(
    desc: &MessageDescriptor,
    bytes: &[u8],
    mode: DecodeMode,
) -> Result<(), SchemeError> {
    decode_message(desc, bytes, 0, mode, 0)
        .map(|_| ())
        .map_err(wire_error_to_scheme_error)
}

fn wire_error_to_scheme_error(err: WireError) -> SchemeError {
    match err {
        WireError::Scheme(se) => se,
        WireError::InvalidUtf8 => SchemeError::InvalidUtf8,
        WireError::UnknownFieldInMapEntry {
            entry_field_number, ..
        } => SchemeError::UnknownField {
            field_number: entry_field_number,
        },
        other => SchemeError::MalformedWire(other.to_string()),
    }
}

fn decode_message(
    desc: &MessageDescriptor,
    bytes: &[u8],
    base_offset: usize,
    mode: DecodeMode,
    depth: usize,
) -> Result<ProtoNode, WireError> {
    let mut acc = MessageAcc::new(desc.clone());
    merge_message_bytes(&mut acc, bytes, base_offset, mode, depth)?;
    Ok(acc.into_node())
}

fn merge_message_bytes(
    acc: &mut MessageAcc,
    bytes: &[u8],
    base_offset: usize,
    mode: DecodeMode,
    depth: usize,
) -> Result<(), WireError> {
    if depth > MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded(MAX_WIRE_DEPTH));
    }

    let strict = mode != DecodeMode::Exact;
    let desc = acc.desc.clone();
    let mut cursor = bytes;
    let mut last_field_number: Option<u32> = None;
    let mut seen_fields: BTreeSet<u32> = BTreeSet::new();
    let mut last_map_keys: BTreeMap<u32, MapKey> = BTreeMap::new();

    while !cursor.is_empty() {
        let record_offset = base_offset + (bytes.len() - cursor.len());
        let (tag, tag_len) = read_varint(&mut cursor)?;
        if strict && tag_len != minimal_varint_len(tag) {
            return Err(WireError::Scheme(SchemeError::NonCanonical {
                offset: record_offset,
                rule: 2,
                detail: format!("non-minimal tag varint ({tag_len} bytes)"),
            }));
        }

        let field_number = parse_field_number(tag)?;
        let wire_type = parse_wire_type(tag)?;

        let Some(field) = desc.get_field_by_number(field_number) else {
            if strict {
                return Err(WireError::Scheme(SchemeError::UnknownField {
                    field_number,
                }));
            }
            let payload = read_wire_payload(wire_type, &mut cursor)?;
            acc.unknown.push(UnknownField {
                field_number,
                wire_type,
                raw_bytes: payload.to_vec(),
            });
            continue;
        };

        if mode == DecodeMode::CosmosAdr027 && field.is_map() {
            return Err(WireError::Scheme(SchemeError::Unsupported(
                "Cosmos ADR-027 rejects map fields".into(),
            )));
        }

        if strict {
            let repeatable = field.is_map() || (field.is_list() && !field.is_packable());
            if let Some(prev) = last_field_number {
                if field_number < prev {
                    return Err(WireError::Scheme(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 1,
                        detail: format!("field {field_number} appears after higher field {prev}"),
                    }));
                }
                if field_number == prev && !repeatable {
                    return Err(WireError::Scheme(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 1,
                        detail: if field.is_list() {
                            format!("duplicate packed repeated field {field_number}")
                        } else {
                            format!("duplicate singular field {field_number}")
                        },
                    }));
                }
            }
            if !repeatable && !seen_fields.insert(field_number) {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 1,
                    detail: format!("duplicate singular field {field_number}"),
                }));
            }
            if repeatable
                && last_field_number != Some(field_number)
                && !seen_fields.insert(field_number)
            {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 1,
                    detail: format!("non-consecutive repeated field {field_number}"),
                }));
            }
            last_field_number = Some(field_number);
        }

        if let Some(oneof) = field.containing_oneof()
            && !oneof.is_synthetic()
        {
            if let Some(&prev_member) = acc.oneofs.get(oneof.name())
                && prev_member != field_number
            {
                if strict {
                    return Err(WireError::Scheme(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 6,
                        detail: format!(
                            "oneof `{}` has multiple members on wire ({prev_member} and {field_number})",
                            oneof.name()
                        ),
                    }));
                }
                acc.fields.remove(&prev_member);
            }
            acc.oneofs.insert(oneof.name().to_owned(), field_number);
        }

        if field.is_map() {
            if wire_type != WireType::LengthDelimited {
                return Err(WireError::WireTypeMismatch {
                    field_number,
                    expected: WireType::LengthDelimited,
                    actual: wire_type,
                });
            }
            let (payload, payload_offset) =
                read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
            let Kind::Message(entry_desc) = field.kind() else {
                return Err(WireError::Malformed(format!(
                    "map field {field_number} lacks entry descriptor"
                )));
            };
            let (key, val) = decode_map_entry(
                field_number,
                &entry_desc,
                payload,
                payload_offset,
                record_offset,
                mode,
                depth + 1,
            )?;

            let entry = acc
                .fields
                .entry(field_number)
                .or_insert_with(|| DecodedField::Map(BTreeMap::new()));
            let DecodedField::Map(map) = entry else {
                unreachable!()
            };

            if strict {
                if let Some(prev_key) = last_map_keys.get(&field_number) {
                    if &key == prev_key || map.contains_key(&key) {
                        return Err(WireError::Scheme(SchemeError::NonCanonical {
                            offset: record_offset,
                            rule: 5,
                            detail: format!("duplicate map key in field {field_number}"),
                        }));
                    }
                    if &key < prev_key {
                        return Err(WireError::Scheme(SchemeError::NonCanonical {
                            offset: record_offset,
                            rule: 5,
                            detail: format!(
                                "map entries in field {field_number} are not sorted by key"
                            ),
                        }));
                    }
                }
                last_map_keys.insert(field_number, key.clone());
            }
            map.insert(key, val);
            continue;
        }

        if field.is_list() {
            let kind = field.kind();
            if field.is_packable() && wire_type == WireType::LengthDelimited {
                let (payload, payload_offset) =
                    read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
                if strict && payload.is_empty() {
                    return Err(WireError::Scheme(SchemeError::NonCanonical {
                        offset: record_offset,
                        rule: 3,
                        detail: format!(
                            "empty packed repeated field {field_number} must be omitted"
                        ),
                    }));
                }
                let entry = acc
                    .fields
                    .entry(field_number)
                    .or_insert_with(|| DecodedField::Repeated(Vec::new()));
                let DecodedField::Repeated(list) = entry else {
                    unreachable!()
                };
                decode_packed_elements(&kind, payload, payload_offset, strict, list)?;
                continue;
            }

            let expected_wt = wire_type_for_kind(&kind)?;
            if wire_type != expected_wt {
                return Err(WireError::WireTypeMismatch {
                    field_number,
                    expected: expected_wt,
                    actual: wire_type,
                });
            }
            if strict && field.is_packable() {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 3,
                    detail: format!("repeated packable field {field_number} is unpacked"),
                }));
            }
            let item = decode_singular_value(
                &kind,
                wire_type,
                &mut cursor,
                bytes,
                base_offset,
                mode,
                depth + 1,
            )?;
            let entry = acc
                .fields
                .entry(field_number)
                .or_insert_with(|| DecodedField::Repeated(Vec::new()));
            let DecodedField::Repeated(list) = entry else {
                unreachable!()
            };
            list.push(item);
            continue;
        }

        let kind = field.kind();
        let expected_wt = wire_type_for_kind(&kind)?;
        if wire_type != expected_wt {
            return Err(WireError::WireTypeMismatch {
                field_number,
                expected: expected_wt,
                actual: wire_type,
            });
        }

        if let Kind::Message(sub_desc) = kind {
            let (payload, payload_offset) =
                read_length_delimited(&mut cursor, bytes, base_offset, strict)?;
            match acc.fields.get_mut(&field_number) {
                Some(DecodedField::Message(existing)) => {
                    merge_message_bytes(existing, payload, payload_offset, mode, depth + 1)?;
                }
                _ => {
                    let mut sub = MessageAcc::new(sub_desc);
                    merge_message_bytes(&mut sub, payload, payload_offset, mode, depth + 1)?;
                    acc.fields.insert(field_number, DecodedField::Message(sub));
                }
            }
            continue;
        }

        let val = decode_singular_value(
            &kind,
            wire_type,
            &mut cursor,
            bytes,
            base_offset,
            mode,
            depth + 1,
        )?;

        if strict && !field_has_explicit_presence(&field) {
            let is_default = match mode {
                DecodeMode::Canonical => is_canonical_default_value(&val),
                DecodeMode::CosmosAdr027 => match &val {
                    FieldValue::Scalar(s) => is_cosmos_default_scalar(s),
                    other => is_canonical_default_value(other),
                },
                DecodeMode::Exact => false,
            };
            if is_default {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: record_offset,
                    rule: 4,
                    detail: format!(
                        "implicit-presence field {field_number} written with default value"
                    ),
                }));
            }
        }

        acc.fields.insert(field_number, DecodedField::Value(val));
    }

    Ok(())
}

fn read_length_delimited<'a>(
    cursor: &mut &'a [u8],
    full_buf: &[u8],
    base_offset: usize,
    strict: bool,
) -> Result<(&'a [u8], usize), WireError> {
    let len_offset = base_offset + (full_buf.len() - cursor.len());
    let (len_u64, len_bytes) = read_varint(cursor)?;
    if strict && len_bytes != minimal_varint_len(len_u64) {
        return Err(WireError::Scheme(SchemeError::NonCanonical {
            offset: len_offset,
            rule: 2,
            detail: format!("non-minimal length varint ({len_bytes} bytes)"),
        }));
    }
    let len = usize::try_from(len_u64).map_err(|_| WireError::VarintOverflow)?;
    if cursor.len() < len {
        return Err(WireError::UnexpectedEof);
    }
    let payload_offset = base_offset + (full_buf.len() - cursor.len());
    let (payload, rest) = cursor.split_at(len);
    *cursor = rest;
    Ok((payload, payload_offset))
}

fn decode_packed_elements(
    kind: &Kind,
    payload: &[u8],
    base_offset: usize,
    strict: bool,
    out: &mut Vec<FieldValue>,
) -> Result<(), WireError> {
    let wt = wire_type_for_kind(kind)?;
    let mut cursor = payload;
    match wt {
        WireType::Varint => {
            while !cursor.is_empty() {
                let elem_offset = base_offset + (payload.len() - cursor.len());
                let scalar = decode_varint_scalar(kind, &mut cursor, elem_offset, strict)?;
                out.push(FieldValue::Scalar(scalar));
            }
        }
        WireType::Fixed32 => {
            if !cursor.len().is_multiple_of(4) {
                return Err(WireError::UnexpectedEof);
            }
            while !cursor.is_empty() {
                let scalar = decode_fixed32_scalar(kind, &mut cursor)?;
                out.push(FieldValue::Scalar(scalar));
            }
        }
        WireType::Fixed64 => {
            if !cursor.len().is_multiple_of(8) {
                return Err(WireError::UnexpectedEof);
            }
            while !cursor.is_empty() {
                let scalar = decode_fixed64_scalar(kind, &mut cursor)?;
                out.push(FieldValue::Scalar(scalar));
            }
        }
        WireType::LengthDelimited => {
            return Err(WireError::Malformed(format!(
                "kind {kind:?} is not packable"
            )));
        }
        other => {
            return Err(WireError::UnsupportedWireType(other as u8));
        }
    }
    Ok(())
}

fn decode_singular_value(
    kind: &Kind,
    wire_type: WireType,
    cursor: &mut &[u8],
    full_buf: &[u8],
    base_offset: usize,
    mode: DecodeMode,
    depth: usize,
) -> Result<FieldValue, WireError> {
    let strict = mode != DecodeMode::Exact;
    let val_offset = base_offset + (full_buf.len() - cursor.len());
    match wire_type {
        WireType::Varint => Ok(FieldValue::Scalar(decode_varint_scalar(
            kind, cursor, val_offset, strict,
        )?)),
        WireType::Fixed32 => Ok(FieldValue::Scalar(decode_fixed32_scalar(kind, cursor)?)),
        WireType::Fixed64 => Ok(FieldValue::Scalar(decode_fixed64_scalar(kind, cursor)?)),
        WireType::LengthDelimited => {
            let (payload, payload_offset) =
                read_length_delimited(cursor, full_buf, base_offset, strict)?;
            match kind {
                Kind::String => {
                    let s = std::str::from_utf8(payload).map_err(|_| WireError::InvalidUtf8)?;
                    Ok(FieldValue::string(s))
                }
                Kind::Bytes => Ok(FieldValue::Bytes(Bytes::copy_from_slice(payload))),
                Kind::Message(sub_desc) => {
                    let child = decode_message(sub_desc, payload, payload_offset, mode, depth)?;
                    Ok(FieldValue::Message(NodeRef::hot(child)))
                }
                other => Err(WireError::Malformed(format!(
                    "unexpected length-delimited kind {other:?}"
                ))),
            }
        }
        other => Err(WireError::UnsupportedWireType(other as u8)),
    }
}

fn decode_varint_scalar(
    kind: &Kind,
    cursor: &mut &[u8],
    val_offset: usize,
    strict: bool,
) -> Result<Scalar, WireError> {
    let (v, v_len) = read_varint(cursor)?;
    if strict && v_len != minimal_varint_len(v) {
        return Err(WireError::Scheme(SchemeError::NonCanonical {
            offset: val_offset,
            rule: 2,
            detail: format!("non-minimal value varint ({v_len} bytes)"),
        }));
    }
    match kind {
        Kind::Bool => {
            if strict && v > 1 {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: val_offset,
                    rule: 2,
                    detail: format!("non-canonical bool varint {v} (expected 0 or 1)"),
                }));
            }
            Ok(Scalar::Bool(v != 0))
        }
        Kind::Int32 => {
            let i = v as i32;
            if strict && v != (i as i64 as u64) {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: val_offset,
                    rule: 2,
                    detail: if i < 0 {
                        "negative int32/enum must use 10-byte two's complement".into()
                    } else {
                        "non-canonical 32-bit varint with non-zero upper bits".into()
                    },
                }));
            }
            Ok(Scalar::Int32(i))
        }
        Kind::Enum(_) => {
            let i = v as i32;
            if strict && v != (i as i64 as u64) {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: val_offset,
                    rule: 2,
                    detail: if i < 0 {
                        "negative int32/enum must use 10-byte two's complement".into()
                    } else {
                        "non-canonical 32-bit varint with non-zero upper bits".into()
                    },
                }));
            }
            Ok(Scalar::Enum(i))
        }
        Kind::Int64 => Ok(Scalar::Int64(v as i64)),
        Kind::Uint32 => {
            if strict && v > u64::from(u32::MAX) {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: val_offset,
                    rule: 2,
                    detail: "non-canonical uint32 varint with non-zero upper bits".into(),
                }));
            }
            Ok(Scalar::Uint32(v as u32))
        }
        Kind::Uint64 => Ok(Scalar::Uint64(v)),
        Kind::Sint32 => {
            if strict && v > u64::from(u32::MAX) {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: val_offset,
                    rule: 2,
                    detail: "non-canonical sint32 varint with non-zero upper bits".into(),
                }));
            }
            Ok(Scalar::Int32(unzigzag32(v as u32)))
        }
        Kind::Sint64 => Ok(Scalar::Int64(unzigzag64(v))),
        other => Err(WireError::Malformed(format!(
            "unexpected varint kind {other:?}"
        ))),
    }
}

fn decode_fixed32_scalar(kind: &Kind, cursor: &mut &[u8]) -> Result<Scalar, WireError> {
    if cursor.len() < 4 {
        return Err(WireError::UnexpectedEof);
    }
    let (head, rest) = cursor.split_at(4);
    *cursor = rest;
    let arr: [u8; 4] = head.try_into().expect("4 bytes");
    match kind {
        Kind::Fixed32 => Ok(Scalar::Uint32(u32::from_le_bytes(arr))),
        Kind::Sfixed32 => Ok(Scalar::Int32(i32::from_le_bytes(arr))),
        Kind::Float => Ok(Scalar::Float(f32::from_le_bytes(arr))),
        other => Err(WireError::Malformed(format!(
            "unexpected fixed32 kind {other:?}"
        ))),
    }
}

fn decode_fixed64_scalar(kind: &Kind, cursor: &mut &[u8]) -> Result<Scalar, WireError> {
    if cursor.len() < 8 {
        return Err(WireError::UnexpectedEof);
    }
    let (head, rest) = cursor.split_at(8);
    *cursor = rest;
    let arr: [u8; 8] = head.try_into().expect("8 bytes");
    match kind {
        Kind::Fixed64 => Ok(Scalar::Uint64(u64::from_le_bytes(arr))),
        Kind::Sfixed64 => Ok(Scalar::Int64(i64::from_le_bytes(arr))),
        Kind::Double => Ok(Scalar::Double(f64::from_le_bytes(arr))),
        other => Err(WireError::Malformed(format!(
            "unexpected fixed64 kind {other:?}"
        ))),
    }
}

fn decode_map_entry(
    map_field_number: u32,
    entry_desc: &MessageDescriptor,
    payload: &[u8],
    payload_offset: usize,
    record_offset: usize,
    mode: DecodeMode,
    depth: usize,
) -> Result<(MapKey, FieldValue), WireError> {
    if depth > MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded(MAX_WIRE_DEPTH));
    }
    let strict = mode != DecodeMode::Exact;
    let key_field = entry_desc
        .get_field_by_number(1)
        .ok_or_else(|| WireError::Malformed("map entry missing key field 1".into()))?;
    let val_field = entry_desc
        .get_field_by_number(2)
        .ok_or_else(|| WireError::Malformed("map entry missing value field 2".into()))?;
    let key_kind = key_field.kind();
    let val_kind = val_field.kind();

    let mut cursor = payload;
    let mut last_num: Option<u32> = None;
    let mut seen_key = false;
    let mut seen_val = false;
    let mut key_val: Option<FieldValue> = None;
    let mut val_msg: Option<MessageAcc> = None;
    let mut val_non_msg: Option<FieldValue> = None;

    while !cursor.is_empty() {
        let entry_rec_offset = payload_offset + (payload.len() - cursor.len());
        let (tag, tag_len) = read_varint(&mut cursor)?;
        if strict && tag_len != minimal_varint_len(tag) {
            return Err(WireError::Scheme(SchemeError::NonCanonical {
                offset: entry_rec_offset,
                rule: 2,
                detail: format!("non-minimal tag varint ({tag_len} bytes)"),
            }));
        }
        let num = parse_field_number(tag)?;
        let wt = parse_wire_type(tag)?;

        if num != 1 && num != 2 {
            if strict {
                return Err(WireError::Scheme(SchemeError::UnknownField {
                    field_number: num,
                }));
            }
            return Err(WireError::UnknownFieldInMapEntry {
                field_number: map_field_number,
                entry_field_number: num,
            });
        }

        if strict && let Some(prev) = last_num {
            if num < prev {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: entry_rec_offset,
                    rule: 1,
                    detail: format!("field {num} appears after higher field {prev}"),
                }));
            }
            if num == prev {
                return Err(WireError::Scheme(SchemeError::NonCanonical {
                    offset: entry_rec_offset,
                    rule: 1,
                    detail: format!("duplicate singular field {num}"),
                }));
            }
        }
        last_num = Some(num);

        if num == 1 {
            let expected_wt = wire_type_for_kind(&key_kind)?;
            if wt != expected_wt {
                return Err(WireError::WireTypeMismatch {
                    field_number: 1,
                    expected: expected_wt,
                    actual: wt,
                });
            }
            seen_key = true;
            key_val = Some(decode_singular_value(
                &key_kind,
                wt,
                &mut cursor,
                payload,
                payload_offset,
                mode,
                depth + 1,
            )?);
        } else {
            let expected_wt = wire_type_for_kind(&val_kind)?;
            if wt != expected_wt {
                return Err(WireError::WireTypeMismatch {
                    field_number: 2,
                    expected: expected_wt,
                    actual: wt,
                });
            }
            seen_val = true;
            if let Kind::Message(ref sub_desc) = val_kind {
                let (sub_payload, sub_offset) =
                    read_length_delimited(&mut cursor, payload, payload_offset, strict)?;
                match &mut val_msg {
                    Some(existing) => {
                        merge_message_bytes(existing, sub_payload, sub_offset, mode, depth + 1)?;
                    }
                    None => {
                        let mut sub = MessageAcc::new(sub_desc.clone());
                        merge_message_bytes(&mut sub, sub_payload, sub_offset, mode, depth + 1)?;
                        val_msg = Some(sub);
                    }
                }
            } else {
                val_non_msg = Some(decode_singular_value(
                    &val_kind,
                    wt,
                    &mut cursor,
                    payload,
                    payload_offset,
                    mode,
                    depth + 1,
                )?);
            }
        }
    }

    if mode == DecodeMode::Canonical && (!seen_key || !seen_val) {
        return Err(WireError::Scheme(SchemeError::NonCanonical {
            offset: record_offset,
            rule: 5,
            detail: "map entry must contain both key (field 1) and value (field 2)".into(),
        }));
    }

    let key_fv = key_val.unwrap_or_else(|| default_field_value(&key_kind));
    let key = field_value_to_map_key(&key_fv)?;

    let value = match val_kind {
        Kind::Message(_) => match val_msg {
            Some(sub) => FieldValue::Message(NodeRef::hot(sub.into_node())),
            None => FieldValue::Message(NodeRef::hot(ProtoNode::empty(RedactionMode::None))),
        },
        _ => val_non_msg.unwrap_or_else(|| default_field_value(&val_kind)),
    };

    Ok((key, value))
}

fn default_field_value(kind: &Kind) -> FieldValue {
    match kind {
        Kind::Bool => FieldValue::Scalar(Scalar::Bool(false)),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => FieldValue::Scalar(Scalar::Int32(0)),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => FieldValue::Scalar(Scalar::Int64(0)),
        Kind::Uint32 | Kind::Fixed32 => FieldValue::Scalar(Scalar::Uint32(0)),
        Kind::Uint64 | Kind::Fixed64 => FieldValue::Scalar(Scalar::Uint64(0)),
        Kind::Float => FieldValue::Scalar(Scalar::Float(0.0)),
        Kind::Double => FieldValue::Scalar(Scalar::Double(0.0)),
        Kind::Enum(_) => FieldValue::Scalar(Scalar::Enum(0)),
        Kind::String => FieldValue::string(""),
        Kind::Bytes => FieldValue::Bytes(Bytes::new()),
        Kind::Message(_) => {
            FieldValue::Message(NodeRef::hot(ProtoNode::empty(RedactionMode::None)))
        }
        _ => FieldValue::Bytes(Bytes::new()),
    }
}

fn field_value_to_map_key(val: &FieldValue) -> Result<MapKey, WireError> {
    match val {
        FieldValue::Scalar(Scalar::Bool(b)) => Ok(MapKey::Bool(*b)),
        FieldValue::Scalar(Scalar::Int32(i)) => Ok(MapKey::Int(i64::from(*i))),
        FieldValue::Scalar(Scalar::Int64(i)) => Ok(MapKey::Int(*i)),
        FieldValue::Scalar(Scalar::Uint32(u)) => Ok(MapKey::Uint(u64::from(*u))),
        FieldValue::Scalar(Scalar::Uint64(u)) => Ok(MapKey::Uint(*u)),
        FieldValue::String(s) => Ok(MapKey::String(s.to_string())),
        _ => Err(WireError::Malformed("invalid map key type".into())),
    }
}
