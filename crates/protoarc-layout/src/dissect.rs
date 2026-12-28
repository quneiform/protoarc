// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wireshark-style layered wire packet dissection driven by `arcstar_dissect.proto` annotations
//! (`protocol` and `display` options) composed with [`protoarc_view`] application-layer parsers
//! (such as HTTP/1.1 and JSON).

use std::fmt::Write as _;
use std::ops::Range;

use buffa::EnumValue;
use buffa_descriptor::{DescriptorPool, FieldKind, MessageDescriptor, SingularKind};
use protoarc_arcstar::{
    Display, DisplayBase, Protocol, Refusal as StarRefusal, StarPath, field_display,
    message_protocol,
};
use protoarc_tree::{
    FieldPath, FieldValue, MapKey, NodeRef, PatchTree, PathStep, ProtoNode, Scalar,
};
use protoarc_view::{ByteRegion, Bytes, Derived, Piece, http, json};

use crate::{LayoutError, LayoutScheme, patch_field, size_of, view};

const MAX_LAYERS: usize = 16;

/// One dissected field in a wire packet, carrying both its Wireshark-style filter/formatting and
/// its exact [`ByteRegion`]s in the enclosing `ProtoArc`.
#[derive(Clone, Debug)]
pub struct DissectedField {
    /// Dot-separated Wireshark display filter name (e.g. `"ip.src"`, `"tcp.dstport"`, `"http.request.method"`).
    pub filter: String,
    /// Human-readable label (e.g. `"Source Address"`, `"Destination Port"`).
    pub label: String,
    /// Path of this field inside its layer's [`ProtoNode`].
    pub path: FieldPath,
    /// Decoded canonical [`FieldValue`].
    pub value: FieldValue,
    /// Formatted display value according to [`DisplayBase`] and bit-flag annotations.
    pub formatted: String,
    /// Exact bit span relative to the start of the wire packet.
    pub wire_bits: Range<u64>,
    /// Exact carrier bits in the enclosing `ProtoArc` (for `carrier.prove_in(...)`).
    pub carrier: ByteRegion,
    /// Full read dependency region in the enclosing `ProtoArc` (includes enclosing headers / lengths).
    pub read: ByteRegion,
}

/// One protocol layer in a dissected packet (e.g. Ethernet II, IPv4, TCP, HTTP/1.1, JSON).
#[derive(Clone, Debug)]
pub struct DissectedLayer {
    /// Short protocol abbreviation (e.g. `"eth"`, `"ip"`, `"tcp"`, `"http"`, `"json"`).
    pub abbrev: String,
    /// Human-readable protocol title (e.g. `"Ethernet II"`, `"Internet Protocol Version 4"`).
    pub name: String,
    /// Optional protobuf message full name when decoded by `protoarc-layout`.
    pub message_name: Option<String>,
    /// Byte span of this layer relative to the start of the wire packet.
    pub wire_bytes: Range<u64>,
    /// Decoded canonical [`ProtoNode`] for this layer.
    pub node: ProtoNode,
    /// Dissected fields in wire declaration order.
    pub fields: Vec<DissectedField>,
}

/// A full layered Wireshark-style dissection of a captured wire packet.
#[derive(Clone, Debug)]
pub struct PacketDissection {
    pub layers: Vec<DissectedLayer>,
}

impl PacketDissection {
    /// Look up any field across all dissected layers by its Wireshark display filter
    /// (for example `"ip.ttl"`, `"tcp.dstport"`, `"http.request.method"`, or `"json.amount"`).
    pub fn field(&self, filter: &str) -> Option<&DissectedField> {
        self.layers
            .iter()
            .flat_map(|layer| layer.fields.iter())
            .find(|f| f.filter == filter)
    }

    /// Look up a dissected layer by short protocol abbreviation (e.g. `"eth"`, `"ip"`, `"tcp"`, `"http"`, `"json"`).
    pub fn layer(&self, abbrev: &str) -> Option<&DissectedLayer> {
        self.layers.iter().find(|l| l.abbrev == abbrev)
    }

    /// Lower a typed edit to a layout-backed field identified by its Wireshark display filter
    /// (such as `"ip.ttl"` or `"tcp.flags"`) into a minimal [`PatchTree`] over `bytes`.
    pub fn patch_field_by_filter(
        &self,
        scheme: &LayoutScheme,
        pool: &DescriptorPool,
        bytes: &dyn Bytes,
        filter: &str,
        value: &FieldValue,
    ) -> Result<PatchTree, LayoutError> {
        for layer in &self.layers {
            if let Some(field) = layer.fields.iter().find(|f| f.filter == filter) {
                let Some(msg_name) = layer.message_name.as_deref() else {
                    return Err(LayoutError::Lowering(format!(
                        "filter '{filter}' belongs to non-layout layer '{}'",
                        layer.abbrev
                    )));
                };
                let desc = pool.message_by_name(msg_name).ok_or_else(|| {
                    LayoutError::Lowering(format!("message '{msg_name}' not found in pool"))
                })?;
                return patch_field(
                    scheme,
                    pool,
                    desc,
                    bytes,
                    layer.wire_bytes.start,
                    &field.path,
                    value,
                );
            }
        }
        Err(LayoutError::Lowering(format!(
            "no dissected field matches filter '{filter}'"
        )))
    }

    /// Render a Wireshark-style protocol tree showing each layer, byte offsets, filter names,
    /// and formatted values.
    pub fn format_tree(&self) -> String {
        let mut out = String::new();
        for layer in &self.layers {
            let _ = writeln!(
                out,
                "▼ {} ({}) [bytes {}..{}, {} B]",
                layer.name,
                layer.abbrev,
                layer.wire_bytes.start,
                layer.wire_bytes.end,
                layer.wire_bytes.end - layer.wire_bytes.start
            );
            for f in &layer.fields {
                let byte_span =
                    format!("{}..{}", f.wire_bits.start / 8, f.wire_bits.end.div_ceil(8));
                let bit_suffix =
                    if !f.wire_bits.start.is_multiple_of(8) || !f.wire_bits.end.is_multiple_of(8) {
                        format!(" ({} bits)", f.wire_bits.end - f.wire_bits.start)
                    } else {
                        String::new()
                    };
                let _ = writeln!(
                    out,
                    "    {:24} {:<22} = {} [bytes {}{}]",
                    f.label, f.filter, f.formatted, byte_span, bit_suffix
                );
            }
        }
        out
    }
}

/// Dissects a layered wire packet starting at byte offset `at` of `bytes` using the root protocol
/// message `root_desc`, following `header_length` and `next` protocol annotations in
/// `arcstar_dissect.proto` across binary headers and into built-in [`protoarc_view`] layers
/// (such as `"view:http/1.1"`, which automatically chains into JSON when `Content-Type` is JSON).
pub fn dissect_layers(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    root_desc: &MessageDescriptor,
    bytes: &dyn Bytes,
    at: u64,
) -> Result<PacketDissection, LayoutError> {
    let mut layers = Vec::new();
    let mut offset = at;
    let mut current_desc = root_desc;
    // Track the header-length and next-protocol selector bits that routed us to the current layer.
    let mut routing_because = ByteRegion::new();

    for _ in 0..MAX_LAYERS {
        let read_view = view(scheme, pool, current_desc, bytes, offset)?;
        let decoded_view = read_view.outcome.map_err(|r| {
            LayoutError::Refused(StarRefusal {
                at: r.at,
                path: StarPath::default(),
                why: r.why,
            })
        })?;
        let fixed_size = size_of(scheme, pool, current_desc)?;
        let protocol = message_protocol(current_desc)?;

        let short_name = current_desc
            .full_name()
            .rsplit('.')
            .next()
            .unwrap_or(current_desc.full_name());
        let (abbrev, name) = match &protocol {
            Some(p) => (
                if p.abbrev.is_empty() {
                    short_name.to_lowercase()
                } else {
                    p.abbrev.clone()
                },
                if p.name.is_empty() {
                    short_name.to_string()
                } else {
                    p.name.clone()
                },
            ),
            None => (short_name.to_lowercase(), short_name.to_string()),
        };

        // Compute dynamic header length if annotated (e.g. IPv4 IHL * 4 or TCP data_offset * 4).
        let layer_len = if let Some(hl) =
            protocol.as_ref().and_then(|p| p.header_length.as_option())
        {
            let hl_path = FieldPath::fields(&hl.field_path);
            if let Some(part) = decoded_view.parts.get(&hl_path) {
                routing_because.add_all(&part.read);
            }
            let raw_val = read_u64(&decoded_view.node, &hl.field_path).ok_or_else(|| {
                LayoutError::Lowering(format!(
                    "{}: header_length field_path {:?} did not decode to an integer",
                    current_desc.full_name(),
                    hl.field_path
                ))
            })?;
            let scale = u64::from(hl.scale.max(1));
            let computed = raw_val
                .checked_mul(scale)
                .and_then(|v| v.checked_add(u64::from(hl.offset)))
                .ok_or_else(|| LayoutError::Lowering("header_length overflow".into()))?;
            if computed < fixed_size || offset.saturating_add(computed) > bytes.len() {
                return Err(LayoutError::Refused(StarRefusal {
                    at: offset,
                    path: StarPath::default(),
                    why: format!(
                        "{abbrev}: computed header length {computed} out of bounds (fixed {fixed_size}, remaining {})",
                        bytes.len().saturating_sub(offset)
                    ),
                }));
            }
            computed
        } else {
            fixed_size
        };

        let mut fields = Vec::new();
        collect_layout_fields(
            pool,
            current_desc,
            &abbrev,
            &decoded_view.node,
            &decoded_view.parts,
            &routing_because,
            offset * 8,
            &mut Vec::new(),
            &mut fields,
        )?;

        let next_target = resolve_next_target(
            protocol.as_ref(),
            &decoded_view.node,
            &decoded_view.parts,
            &mut routing_because,
        );

        layers.push(DissectedLayer {
            abbrev,
            name,
            message_name: Some(current_desc.full_name().to_string()),
            wire_bytes: offset..offset + layer_len,
            node: decoded_view.node,
            fields,
        });

        offset += layer_len;

        match next_target.as_deref() {
            Some("view:http/1.1") => {
                if offset < bytes.len() {
                    dissect_http_and_body(bytes, offset, &routing_because, &mut layers)?;
                }
                break;
            }
            Some(msg_name) => {
                let Some(next_desc) = pool.message_by_name(msg_name) else {
                    return Err(LayoutError::Lowering(format!(
                        "next protocol target '{msg_name}' not found in descriptor pool"
                    )));
                };
                current_desc = next_desc;
            }
            None => break,
        }
    }

    Ok(PacketDissection { layers })
}

fn resolve_next_target(
    protocol: Option<&Protocol>,
    node: &ProtoNode,
    parts: &std::collections::BTreeMap<FieldPath, protoarc_view::Part>,
    routing_because: &mut ByteRegion,
) -> Option<String> {
    let next = protocol?.next.as_option()?;
    let path = FieldPath::fields(&next.field_path);
    if let Some(part) = parts.get(&path) {
        routing_because.add_all(&part.read);
    }
    let key = read_u64(node, &next.field_path)?;
    next.cases
        .iter()
        .find(|c| c.key == key)
        .map(|c| c.target.clone())
}

fn read_u64(node: &ProtoNode, numbers: &[u32]) -> Option<u64> {
    let mut current = node;
    for (idx, &num) in numbers.iter().enumerate() {
        let val = current.get_field(num)?;
        if idx + 1 == numbers.len() {
            return match val {
                FieldValue::Scalar(Scalar::Uint64(v)) => Some(*v),
                FieldValue::Scalar(Scalar::Uint32(v)) => Some(u64::from(*v)),
                _ => None,
            };
        }
        match val {
            FieldValue::Message(NodeRef::Hot(child)) => current = child,
            _ => return None,
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn collect_layout_fields(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    abbrev: &str,
    node: &ProtoNode,
    parts: &std::collections::BTreeMap<FieldPath, protoarc_view::Part>,
    routing_because: &ByteRegion,
    layer_base_bits: u64,
    prefix: &mut Vec<u32>,
    out: &mut Vec<DissectedField>,
) -> Result<(), LayoutError> {
    for field in desc.fields() {
        prefix.push(field.number());
        let display = field_display(field)?;
        let path = FieldPath::fields(prefix);

        match field.kind() {
            FieldKind::Singular(SingularKind::Message(msg_idx)) => {
                let child_desc = pool.message(msg_idx);
                if let Some(FieldValue::Message(NodeRef::Hot(child_node))) =
                    node.get_field(field.number())
                {
                    collect_layout_fields(
                        pool,
                        child_desc,
                        abbrev,
                        child_node,
                        parts,
                        routing_because,
                        layer_base_bits,
                        prefix,
                        out,
                    )?;
                }
            }
            FieldKind::List(_) => {
                // Aggregate fixed-count array (e.g. MAC address or IPv4 address) as one Wireshark field.
                let val = node
                    .get_field(field.number())
                    .cloned()
                    .unwrap_or_else(|| FieldValue::repeated(Vec::new()));
                let count = match &val {
                    FieldValue::Repeated(v) => v.len(),
                    _ => 0,
                };
                let mut carrier = ByteRegion::new();
                let mut read = routing_because.clone();
                let mut min_bit = u64::MAX;
                let mut max_bit = 0u64;
                for i in 0..count {
                    let mut steps: Vec<PathStep> =
                        prefix.iter().map(|&n| PathStep::field(n)).collect();
                    if let Some(last) = steps.last_mut() {
                        *last = PathStep::index(last.field_number, i);
                    }
                    let elem_path = FieldPath::new(steps);
                    if let Some(part) = parts.get(&elem_path) {
                        carrier.add_all(&part.carrier);
                        read.add_all(&part.read);
                        for (_, bits) in part.carrier.iter() {
                            min_bit = min_bit.min(bits.start);
                            max_bit = max_bit.max(bits.end);
                        }
                    }
                }
                let wire_bits = if min_bit <= max_bit {
                    min_bit..max_bit
                } else {
                    layer_base_bits..layer_base_bits
                };
                out.push(make_dissected_field(
                    abbrev,
                    field.name(),
                    display.as_ref(),
                    path,
                    val,
                    wire_bits,
                    carrier,
                    read,
                ));
            }
            FieldKind::Singular(singular) => {
                let default_scalar = match singular {
                    SingularKind::Scalar(
                        buffa_descriptor::ScalarType::Uint32
                        | buffa_descriptor::ScalarType::Fixed32,
                    ) => FieldValue::Scalar(Scalar::Uint32(0)),
                    SingularKind::Scalar(
                        buffa_descriptor::ScalarType::Sint32
                        | buffa_descriptor::ScalarType::Int32
                        | buffa_descriptor::ScalarType::Sfixed32,
                    ) => FieldValue::Scalar(Scalar::Int32(0)),
                    SingularKind::Scalar(
                        buffa_descriptor::ScalarType::Sint64
                        | buffa_descriptor::ScalarType::Int64
                        | buffa_descriptor::ScalarType::Sfixed64,
                    ) => FieldValue::Scalar(Scalar::Int64(0)),
                    _ => FieldValue::Scalar(Scalar::Uint64(0)),
                };
                let val = node
                    .get_field(field.number())
                    .cloned()
                    .unwrap_or(default_scalar);
                let (carrier, mut read, wire_bits) = if let Some(part) = parts.get(&path) {
                    let mut min_bit = u64::MAX;
                    let mut max_bit = 0u64;
                    for (_, bits) in part.carrier.iter() {
                        min_bit = min_bit.min(bits.start);
                        max_bit = max_bit.max(bits.end);
                    }
                    let wb = if min_bit <= max_bit {
                        min_bit..max_bit
                    } else {
                        layer_base_bits..layer_base_bits
                    };
                    (part.carrier.clone(), part.read.clone(), wb)
                } else {
                    (
                        ByteRegion::new(),
                        ByteRegion::new(),
                        layer_base_bits..layer_base_bits,
                    )
                };
                read.add_all(routing_because);
                out.push(make_dissected_field(
                    abbrev,
                    field.name(),
                    display.as_ref(),
                    path,
                    val,
                    wire_bits,
                    carrier,
                    read,
                ));
            }
            FieldKind::Map { .. } => {}
        }
        prefix.pop();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn make_dissected_field(
    abbrev: &str,
    field_name: &str,
    display: Option<&Display>,
    path: FieldPath,
    value: FieldValue,
    wire_bits: Range<u64>,
    carrier: ByteRegion,
    read: ByteRegion,
) -> DissectedField {
    let filter = display
        .filter(|d| !d.filter.is_empty())
        .map(|d| d.filter.clone())
        .unwrap_or_else(|| format!("{abbrev}.{field_name}"));
    let label = display
        .filter(|d| !d.label.is_empty())
        .map(|d| d.label.clone())
        .unwrap_or_else(|| field_name.to_string());
    let formatted = format_value(&value, display, wire_bits.end - wire_bits.start);
    DissectedField {
        filter,
        label,
        path,
        value,
        formatted,
        wire_bits,
        carrier,
        read,
    }
}

fn format_value(value: &FieldValue, display: Option<&Display>, bit_width: u64) -> String {
    let base = display
        .and_then(|d| match d.base {
            EnumValue::Known(b) => Some(b),
            EnumValue::Unknown(_) => None,
        })
        .unwrap_or(DisplayBase::DISPLAY_BASE_UNSPECIFIED);

    let as_u64 = |v: &FieldValue| -> Option<u64> {
        match v {
            FieldValue::Scalar(Scalar::Uint64(n)) => Some(*n),
            FieldValue::Scalar(Scalar::Uint32(n)) => Some(u64::from(*n)),
            _ => None,
        }
    };

    match (base, value) {
        (DisplayBase::MAC, FieldValue::Repeated(octets)) if octets.len() == 6 => octets
            .iter()
            .map(|v| match as_u64(v) {
                Some(b) => format!("{b:02x}"),
                None => "??".into(),
            })
            .collect::<Vec<_>>()
            .join(":"),
        (DisplayBase::IPV4, FieldValue::Repeated(octets)) if octets.len() == 4 => octets
            .iter()
            .map(|v| match as_u64(v) {
                Some(b) => format!("{b}"),
                None => "?".into(),
            })
            .collect::<Vec<_>>()
            .join("."),
        (DisplayBase::IPV4, val) if as_u64(val).is_some() => {
            let b = (as_u64(val).unwrap() as u32).to_be_bytes();
            format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
        }
        (DisplayBase::IPV6, FieldValue::Repeated(octets)) if octets.len() == 16 => {
            let mut raw = [0u8; 16];
            let mut ok = true;
            for (dst, v) in raw.iter_mut().zip(octets.iter()) {
                match as_u64(v) {
                    Some(b) if b <= 0xff => *dst = b as u8,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                std::net::Ipv6Addr::from(raw).to_string()
            } else {
                format!("{value:?}")
            }
        }
        (DisplayBase::IPV6, FieldValue::Repeated(words)) if words.len() == 8 => {
            let mut segs = [0u16; 8];
            let mut ok = true;
            for (dst, v) in segs.iter_mut().zip(words.iter()) {
                match as_u64(v) {
                    Some(w) if w <= 0xffff => *dst = w as u16,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                std::net::Ipv6Addr::from(segs).to_string()
            } else {
                format!("{value:?}")
            }
        }
        (DisplayBase::HEX, val) if as_u64(val).is_some() => {
            let v = as_u64(val).unwrap();
            let hex_digits = (bit_width.div_ceil(4) as usize).max(2);
            format!("0x{v:0hex_digits$x}")
        }
        (DisplayBase::BIN, val) if as_u64(val).is_some() => {
            let v = as_u64(val).unwrap();
            let width = (bit_width as usize).max(1);
            format!("0b{v:0width$b}")
        }
        (DisplayBase::BITMASK, val) if as_u64(val).is_some() => {
            let v = as_u64(val).unwrap();
            let hex_digits = (bit_width.div_ceil(4) as usize).max(2);
            let mut names = Vec::new();
            if let Some(d) = display {
                for f in &d.flags {
                    if f.bit < 64 && ((v >> f.bit) & 1) == 1 {
                        names.push(f.name.as_str());
                    }
                }
            }
            if names.is_empty() {
                format!("0x{v:0hex_digits$x}")
            } else {
                format!("0x{v:0hex_digits$x} [{}]", names.join(", "))
            }
        }
        (DisplayBase::UTF8, FieldValue::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        (_, FieldValue::Scalar(Scalar::Uint64(v))) => v.to_string(),
        (_, FieldValue::Scalar(Scalar::Uint32(v))) => v.to_string(),
        (_, FieldValue::Scalar(Scalar::Int64(v))) => v.to_string(),
        (_, FieldValue::Scalar(Scalar::Int32(v))) => v.to_string(),
        (_, FieldValue::Scalar(Scalar::Bool(v))) => v.to_string(),
        (_, FieldValue::String(s)) => s.to_string(),
        (_, FieldValue::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        _ => format!("{value:?}"),
    }
}

fn dissect_http_and_body(
    bytes: &dyn Bytes,
    payload_start: u64,
    routing_because: &ByteRegion,
    layers: &mut Vec<DissectedLayer>,
) -> Result<(), LayoutError> {
    let payload_end = bytes.len();
    let payload_len = payload_end - payload_start;
    let payload_raw = bytes
        .read(payload_start..payload_end)
        .map_err(|r| {
            LayoutError::Refused(StarRefusal {
                at: r.at,
                path: StarPath::default(),
                why: r.why,
            })
        })?
        .into_owned();

    let end_region = bytes
        .read_region(payload_end * 8..payload_end * 8 + 1)
        .union(routing_because);
    let derived = Derived::new(
        bytes,
        payload_raw,
        vec![Piece {
            bytes: 0..payload_len,
            from: payload_start..payload_end,
            unit: (1, 1),
            because: routing_because.clone(),
        }],
        end_region,
    )
    .map_err(|r| {
        LayoutError::Refused(StarRefusal {
            at: payload_start + r.at,
            path: StarPath::default(),
            why: r.why,
        })
    })?;

    let http_read = http::request(&derived);
    let http_view = http_read.outcome.map_err(|r| {
        LayoutError::Refused(StarRefusal {
            at: payload_start + r.at,
            path: StarPath::default(),
            why: format!("http/1.1: {}", r.why),
        })
    })?;

    let mut http_fields = Vec::new();
    let mut is_json = false;

    if let Some(val) = http_view.node.get_field(http::METHOD).cloned()
        && let Some(part) = http_view.parts.get(&FieldPath::fields(&[http::METHOD]))
    {
        http_fields.push(DissectedField {
            filter: "http.request.method".into(),
            label: "Request Method".into(),
            path: FieldPath::fields(&[http::METHOD]),
            formatted: format_value(&val, None, 0),
            value: val,
            wire_bits: region_bit_span(&part.carrier),
            carrier: part.carrier.clone(),
            read: part.read.clone(),
        });
    }
    if let Some(val) = http_view.node.get_field(http::TARGET).cloned()
        && let Some(part) = http_view.parts.get(&FieldPath::fields(&[http::TARGET]))
    {
        http_fields.push(DissectedField {
            filter: "http.request.uri".into(),
            label: "Request URI".into(),
            path: FieldPath::fields(&[http::TARGET]),
            formatted: format_value(&val, None, 0),
            value: val,
            wire_bits: region_bit_span(&part.carrier),
            carrier: part.carrier.clone(),
            read: part.read.clone(),
        });
    }
    if let Some(FieldValue::Repeated(headers)) = http_view.node.get_field(http::HEADERS) {
        for (i, hdr) in headers.iter().enumerate() {
            let FieldValue::Message(NodeRef::Hot(hnode)) = hdr else {
                continue;
            };
            let hname = match hnode.get_field(http::NAME) {
                Some(FieldValue::String(s)) => s.clone(),
                _ => continue,
            };
            let hval = hnode
                .get_field(http::VALUE)
                .cloned()
                .unwrap_or_else(|| FieldValue::bytes([]));
            let hval_str = format_value(&hval, None, 0);
            if hname.eq_ignore_ascii_case("content-type")
                && hval_str.to_ascii_lowercase().contains("application/json")
            {
                is_json = true;
            }
            let val_path = http::header(i, http::VALUE);
            if let Some(part) = http_view.parts.get(&val_path) {
                let lower = hname.to_ascii_lowercase();
                http_fields.push(DissectedField {
                    filter: format!("http.header.{lower}"),
                    label: format!("Header: {hname}"),
                    path: val_path,
                    formatted: hval_str,
                    value: hval,
                    wire_bits: region_bit_span(&part.carrier),
                    carrier: part.carrier.clone(),
                    read: part.read.clone(),
                });
            }
        }
    }
    let mut http_fields_body_span = None;
    if let Some(val) = http_view.node.get_field(http::BODY).cloned()
        && let Some(part) = http_view.parts.get(&FieldPath::fields(&[http::BODY]))
    {
        let body_len = match &val {
            FieldValue::Bytes(b) => b.len(),
            _ => 0,
        };
        let wire_bits = region_bit_span(&part.carrier);
        http_fields_body_span = Some(wire_bits.start / 8..wire_bits.end.div_ceil(8));
        http_fields.push(DissectedField {
            filter: "http.file_data".into(),
            label: "HTTP Body".into(),
            path: FieldPath::fields(&[http::BODY]),
            formatted: format!("({body_len} B)"),
            value: val,
            wire_bits,
            carrier: part.carrier.clone(),
            read: part.read.clone(),
        });
    }

    layers.push(DissectedLayer {
        abbrev: "http".into(),
        name: "Hypertext Transfer Protocol (HTTP/1.1)".into(),
        message_name: None,
        wire_bytes: payload_start..payload_end,
        node: http_view.node,
        fields: http_fields,
    });

    if is_json
        && let Ok(body_derived) = http::body(&derived)
        && body_derived.len() > 0
    {
        let json_read = json::parse(&body_derived);
        if let Ok(json_view) = json_read.outcome {
            let mut json_fields = Vec::new();
            let mut body_min_byte = u64::MAX;
            let mut body_max_byte = 0u64;
            collect_json_fields(
                &json_view.node,
                &json_view.parts,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut json_fields,
            );
            for f in &json_fields {
                body_min_byte = body_min_byte.min(f.wire_bits.start / 8);
                body_max_byte = body_max_byte.max(f.wire_bits.end.div_ceil(8));
            }
            let wire_bytes = http_fields_body_span.unwrap_or(if body_min_byte <= body_max_byte {
                body_min_byte..body_max_byte
            } else {
                payload_end..payload_end
            });
            layers.push(DissectedLayer {
                abbrev: "json".into(),
                name: "JavaScript Object Notation (JSON)".into(),
                message_name: None,
                wire_bytes,
                node: json_view.node,
                fields: json_fields,
            });
        }
    }

    Ok(())
}

fn collect_json_fields(
    node: &ProtoNode,
    parts: &std::collections::BTreeMap<FieldPath, protoarc_view::Part>,
    keys: &mut Vec<String>,
    steps: &mut Vec<PathStep>,
    out: &mut Vec<DissectedField>,
) {
    match node.get_field(json::field::OBJECT) {
        Some(FieldValue::Map(map)) => {
            for (k, v) in map.iter() {
                let MapKey::String(key) = k else { continue };
                let FieldValue::Message(NodeRef::Hot(child)) = v else {
                    continue;
                };
                keys.push(key.clone());
                steps.push(PathStep::key(
                    json::field::OBJECT,
                    MapKey::String(key.clone()),
                ));
                collect_json_fields(child, parts, keys, steps, out);
                steps.pop();
                keys.pop();
            }
            return;
        }
        Some(FieldValue::MerkleMap(map)) => {
            for (k, v) in map.collect_entries() {
                let MapKey::String(key) = k else { continue };
                let FieldValue::Message(NodeRef::Hot(child)) = v else {
                    continue;
                };
                keys.push(key.clone());
                steps.push(PathStep::key(
                    json::field::OBJECT,
                    MapKey::String(key.clone()),
                ));
                collect_json_fields(&child, parts, keys, steps, out);
                steps.pop();
                keys.pop();
            }
            return;
        }
        _ => {}
    }

    for leaf_field in [
        json::field::STRING,
        json::field::NUMBER,
        json::field::BOOL,
        json::field::NULL,
    ] {
        if let Some(val) = node.get_field(leaf_field) {
            let mut leaf_steps = steps.clone();
            leaf_steps.push(PathStep::field(leaf_field));
            let path = FieldPath::new(leaf_steps);
            if let Some(part) = parts.get(&path) {
                let dotted = keys.join(".");
                let filter = if dotted.is_empty() {
                    "json".to_string()
                } else {
                    format!("json.{dotted}")
                };
                out.push(DissectedField {
                    filter,
                    label: dotted,
                    path,
                    formatted: format_value(val, None, 0),
                    value: val.clone(),
                    wire_bits: region_bit_span(&part.carrier),
                    carrier: part.carrier.clone(),
                    read: part.read.clone(),
                });
            }
        }
    }
}

fn region_bit_span(region: &ByteRegion) -> Range<u64> {
    let mut min_bit = u64::MAX;
    let mut max_bit = 0u64;
    for (_, bits) in region.iter() {
        min_bit = min_bit.min(bits.start);
        max_bit = max_bit.max(bits.end);
    }
    if min_bit <= max_bit {
        min_bit..max_bit
    } else {
        0..0
    }
}
