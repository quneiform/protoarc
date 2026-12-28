// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict RFC 8259 JSON views over [`Bytes`] (composable on top of `http::body` [`crate::Derived`]).
//!
//! Refuses duplicate object keys, trailing commas, leading zeros on numbers, unescaped
//! control characters, invalid UTF-8, excessive nesting, and trailing tokens. Records exact
//! `carrier` (value bytes), `read` (framing + keys + value), `shape` (structural punctuation
//! and keys), and `rest` (insignificant whitespace) [`ByteRegion`]s.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_tree::{
    FieldPath, FieldValue, MapKey, NodeRef, PathStep, ProtoNode, RedactionMode, Scalar,
};

use crate::{ByteRegion, Bytes, Part, Read, Refusal, Traced, View};

/// Maximum JSON nesting depth before refusal.
pub const MAX_DEPTH: usize = 64;

/// Field numbers on a JSON `ProtoNode` value.
pub mod field {
    pub const NULL: u32 = 1;
    pub const BOOL: u32 = 2;
    pub const NUMBER: u32 = 3;
    pub const STRING: u32 = 4;
    pub const ARRAY: u32 = 5;
    pub const OBJECT: u32 = 6;
    pub const EMPTY_ARRAY: u32 = 7;
    pub const EMPTY_OBJECT: u32 = 8;
}

/// Build the [`FieldPath`] addressing a nested object key path inside a JSON [`View`]
/// (for example `object_path(&["params"])` or `object_path(&["result", "balance"])`).
pub fn object_path(keys: &[&str]) -> FieldPath {
    FieldPath::new(
        keys.iter()
            .map(|&k| PathStep::key(field::OBJECT, MapKey::String(k.to_string())))
            .collect(),
    )
}

/// Build the [`FieldPath`] addressing a string value inside a JSON object key
/// (e.g. `object_string_path(&["method"])` → `#6["method"]#4`).
pub fn object_string_path(keys: &[&str]) -> FieldPath {
    let mut steps: Vec<PathStep> = keys
        .iter()
        .map(|&k| PathStep::key(field::OBJECT, MapKey::String(k.to_string())))
        .collect();
    steps.push(PathStep::field(field::STRING));
    FieldPath::new(steps)
}

/// Parse strict RFC 8259 JSON from `bytes` into a [`View`] with exact per-value `carrier`
/// and `read` [`ByteRegion`]s.
pub fn parse(bytes: &dyn Bytes) -> Read<View> {
    let traced = Traced::new(bytes);
    let outcome = parse_inner(&traced);
    Read {
        outcome,
        read: traced.into_region(),
    }
}

struct Parser<'a> {
    bytes: &'a dyn Bytes,
    raw: Vec<u8>,
    pos: usize,
    parts: BTreeMap<FieldPath, Part>,
    shape: ByteRegion,
    rest: ByteRegion,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a dyn Bytes) -> Result<Self, Refusal> {
        let len = bytes.len();
        let raw = bytes.read(0..len)?.into_owned();
        if std::str::from_utf8(&raw).is_err() {
            return Err(Refusal::new(0, "JSON input is not valid UTF-8"));
        }
        Ok(Self {
            bytes,
            raw,
            pos: 0,
            parts: BTreeMap::new(),
            shape: ByteRegion::new(),
            rest: ByteRegion::new(),
        })
    }

    fn region(&self, start: usize, end: usize) -> ByteRegion {
        self.bytes.read_region((start as u64) * 8..(end as u64) * 8)
    }

    fn carrier(&self, start: usize, end: usize) -> ByteRegion {
        self.bytes.carrier((start as u64) * 8..(end as u64) * 8)
    }

    fn skip_ws(&mut self, framing: &mut ByteRegion) {
        let start = self.pos;
        while let Some(&b) = self.raw.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos > start {
            let ws = self.region(start, self.pos);
            self.rest.add_all(&ws);
            framing.add_all(&ws);
        }
    }

    fn parse_value(
        &mut self,
        depth: usize,
        framing: &ByteRegion,
        path: &mut Vec<PathStep>,
    ) -> Result<ProtoNode, Refusal> {
        if depth > MAX_DEPTH {
            return Err(Refusal::new(
                self.pos as u64,
                "JSON nesting exceeds maximum depth",
            ));
        }
        let mut local_framing = framing.clone();
        self.skip_ws(&mut local_framing);
        let Some(&b) = self.raw.get(self.pos) else {
            return Err(Refusal::new(self.pos as u64, "unexpected end of JSON"));
        };
        match b {
            b'n' => self.parse_literal(
                b"null",
                field::NULL,
                FieldValue::Scalar(Scalar::Bool(true)),
                &local_framing,
                path,
            ),
            b't' => self.parse_literal(
                b"true",
                field::BOOL,
                FieldValue::Scalar(Scalar::Bool(true)),
                &local_framing,
                path,
            ),
            b'f' => self.parse_literal(
                b"false",
                field::BOOL,
                FieldValue::Scalar(Scalar::Bool(false)),
                &local_framing,
                path,
            ),
            b'"' => {
                let (val, start, end) = self.parse_string()?;
                let carrier = self.carrier(start, end);
                let mut read = local_framing;
                read.add_all(&self.region(start, end));
                path.push(PathStep::field(field::STRING));
                self.parts
                    .insert(FieldPath::new(path.clone()), Part { carrier, read });
                path.pop();
                let mut fields = BTreeMap::new();
                fields.insert(field::STRING, FieldValue::String(Arc::from(val)));
                Ok(ProtoNode::new(RedactionMode::None, fields, Vec::new()))
            }
            b'-' | b'0'..=b'9' => {
                let (num, start, end) = self.parse_number()?;
                let carrier = self.carrier(start, end);
                let mut read = local_framing;
                read.add_all(&self.region(start, end));
                // Unquoted JSON numbers terminate because the byte at `end` is NOT a
                // digit / '.' / 'e' / 'E' (or EOF). Record that lookahead delimiter in `read`
                // so a write changing `{"n":1 }` -> `{"n":12}` invalidates this field.
                if end < self.raw.len() {
                    read.add_all(&self.region(end, end + 1));
                } else {
                    let eof_bit = (end as u64) * 8;
                    read.add_all(&self.bytes.read_region(eof_bit..eof_bit + 1));
                }
                path.push(PathStep::field(field::NUMBER));
                self.parts
                    .insert(FieldPath::new(path.clone()), Part { carrier, read });
                path.pop();
                let mut fields = BTreeMap::new();
                fields.insert(field::NUMBER, FieldValue::String(Arc::from(num)));
                Ok(ProtoNode::new(RedactionMode::None, fields, Vec::new()))
            }
            b'[' => self.parse_array(depth, &local_framing, path),
            b'{' => self.parse_object(depth, &local_framing, path),
            _ => Err(Refusal::new(
                self.pos as u64,
                format!("unexpected JSON token 0x{b:02x}"),
            )),
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        fnum: u32,
        fv: FieldValue,
        framing: &ByteRegion,
        path: &mut Vec<PathStep>,
    ) -> Result<ProtoNode, Refusal> {
        let start = self.pos;
        let end = start + lit.len();
        if self.raw.get(start..end) != Some(lit) {
            return Err(Refusal::new(start as u64, "invalid JSON literal"));
        }
        self.pos = end;
        let carrier = self.carrier(start, end);
        let mut read = framing.clone();
        read.add_all(&self.region(start, end));
        if end < self.raw.len() {
            read.add_all(&self.region(end, end + 1));
        } else {
            let eof_bit = (end as u64) * 8;
            read.add_all(&self.bytes.read_region(eof_bit..eof_bit + 1));
        }
        path.push(PathStep::field(fnum));
        self.parts
            .insert(FieldPath::new(path.clone()), Part { carrier, read });
        path.pop();
        let mut fields = BTreeMap::new();
        fields.insert(fnum, fv);
        Ok(ProtoNode::new(RedactionMode::None, fields, Vec::new()))
    }

    fn parse_string(&mut self) -> Result<(String, usize, usize), Refusal> {
        let start = self.pos;
        if self.raw.get(self.pos) != Some(&b'"') {
            return Err(Refusal::new(self.pos as u64, "expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.raw.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok((out, start, self.pos));
                }
                0x00..=0x1f => {
                    return Err(Refusal::new(
                        self.pos as u64,
                        "unescaped control character in JSON string",
                    ));
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.raw.get(self.pos) else {
                        return Err(Refusal::new(self.pos as u64, "unterminated JSON escape"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.read_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&code_unit) {
                                // High surrogate: MUST be immediately followed by `\uXXXX` low surrogate.
                                if self.raw.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(Refusal::new(
                                        self.pos as u64,
                                        "unpaired high surrogate in \\u escape",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.read_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(Refusal::new(
                                        self.pos as u64,
                                        "invalid low surrogate after high surrogate in \\u escape",
                                    ));
                                }
                                let cp = 0x10000
                                    + ((u32::from(code_unit - 0xD800) << 10)
                                        | u32::from(low - 0xDC00));
                                char::from_u32(cp).expect("valid surrogate pair scalar")
                            } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                                return Err(Refusal::new(
                                    self.pos as u64,
                                    "unpaired low surrogate in \\u escape",
                                ));
                            } else {
                                char::from_u32(u32::from(code_unit))
                                    .expect("non-surrogate BMP scalar")
                            };
                            out.push(ch);
                        }
                        _ => {
                            return Err(Refusal::new(
                                self.pos as u64,
                                format!("invalid JSON escape '\\{}'", esc as char),
                            ));
                        }
                    }
                }
                _ => {
                    // Valid UTF-8 checked up front; advance one char.
                    let rest = std::str::from_utf8(&self.raw[self.pos..])
                        .map_err(|_| Refusal::new(self.pos as u64, "invalid UTF-8"))?;
                    let ch = rest.chars().next().expect("non-empty rest");
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(Refusal::new(start as u64, "unterminated JSON string"))
    }

    fn read_hex4(&mut self) -> Result<u16, Refusal> {
        let hex = self
            .raw
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| Refusal::new(self.pos as u64, "truncated \\u escape"))?;
        if !hex.iter().all(u8::is_ascii_hexdigit) {
            return Err(Refusal::new(self.pos as u64, "invalid hex in \\u escape"));
        }
        let hex_str = std::str::from_utf8(hex).expect("ascii hex");
        let val = u16::from_str_radix(hex_str, 16).expect("4 ascii hex digits");
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<(String, usize, usize), Refusal> {
        let start = self.pos;
        if self.raw.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.raw.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                if self.raw.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    return Err(Refusal::new(
                        start as u64,
                        "non-canonical leading zero in JSON number",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.raw.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(Refusal::new(
                    self.pos as u64,
                    "expected digit in JSON number",
                ));
            }
        }
        if self.raw.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !self.raw.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(Refusal::new(
                    self.pos as u64,
                    "expected fractional digit in JSON number",
                ));
            }
            while self.raw.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        if matches!(self.raw.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.raw.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.raw.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(Refusal::new(
                    self.pos as u64,
                    "expected exponent digit in JSON number",
                ));
            }
            while self.raw.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.raw[start..self.pos])
            .expect("ascii number")
            .to_string();
        Ok((s, start, self.pos))
    }

    fn parse_array(
        &mut self,
        depth: usize,
        framing: &ByteRegion,
        path: &mut Vec<PathStep>,
    ) -> Result<ProtoNode, Refusal> {
        let open_pos = self.pos;
        self.pos += 1;
        let open_reg = self.region(open_pos, self.pos);
        self.shape.add_all(&open_reg);
        let mut running = framing.clone();
        running.add_all(&open_reg);
        self.skip_ws(&mut running);

        let mut items = Vec::new();
        if self.raw.get(self.pos) == Some(&b']') {
            let close_pos = self.pos;
            self.pos += 1;
            let close_reg = self.region(close_pos, self.pos);
            self.shape.add_all(&close_reg);
            running.add_all(&close_reg);
            let carrier = self.carrier(open_pos, self.pos);
            path.push(PathStep::field(field::EMPTY_ARRAY));
            self.parts.insert(
                FieldPath::new(path.clone()),
                Part {
                    carrier,
                    read: running,
                },
            );
            path.pop();
            let mut fields = BTreeMap::new();
            fields.insert(field::EMPTY_ARRAY, FieldValue::Scalar(Scalar::Bool(true)));
            return Ok(ProtoNode::new(RedactionMode::None, fields, Vec::new()));
        }

        let mut idx = 0usize;
        loop {
            let elem_start = self.pos;
            path.push(PathStep::index(field::ARRAY, idx));
            let elem = self.parse_value(depth + 1, &running, path)?;
            path.pop();
            items.push(FieldValue::Message(NodeRef::Hot(Arc::new(elem))));
            // Later element positions depend on bytes scanned through this element.
            running.add_all(&self.region(elem_start, self.pos));
            self.skip_ws(&mut running);
            match self.raw.get(self.pos) {
                Some(&b',') => {
                    let comma = self.pos;
                    self.pos += 1;
                    let r = self.region(comma, self.pos);
                    self.shape.add_all(&r);
                    running.add_all(&r);
                    idx += 1;
                }
                Some(&b']') => {
                    let close = self.pos;
                    self.pos += 1;
                    self.shape.add_all(&self.region(close, self.pos));
                    break;
                }
                _ => {
                    return Err(Refusal::new(
                        self.pos as u64,
                        "expected ',' or ']' in JSON array",
                    ));
                }
            }
        }
        let mut fields = BTreeMap::new();
        fields.insert(field::ARRAY, FieldValue::Repeated(Arc::from(items)));
        Ok(ProtoNode::new(RedactionMode::None, fields, Vec::new()))
    }

    fn parse_object(
        &mut self,
        depth: usize,
        framing: &ByteRegion,
        path: &mut Vec<PathStep>,
    ) -> Result<ProtoNode, Refusal> {
        let open_pos = self.pos;
        self.pos += 1;
        let open_reg = self.region(open_pos, self.pos);
        self.shape.add_all(&open_reg);
        let mut running = framing.clone();
        running.add_all(&open_reg);
        self.skip_ws(&mut running);

        let mut entries = BTreeMap::new();
        if self.raw.get(self.pos) == Some(&b'}') {
            let close_pos = self.pos;
            self.pos += 1;
            let close_reg = self.region(close_pos, self.pos);
            self.shape.add_all(&close_reg);
            running.add_all(&close_reg);
            let carrier = self.carrier(open_pos, self.pos);
            path.push(PathStep::field(field::EMPTY_OBJECT));
            self.parts.insert(
                FieldPath::new(path.clone()),
                Part {
                    carrier,
                    read: running,
                },
            );
            path.pop();
            let mut fields = BTreeMap::new();
            fields.insert(field::EMPTY_OBJECT, FieldValue::Scalar(Scalar::Bool(true)));
            return Ok(ProtoNode::new(RedactionMode::None, fields, Vec::new()));
        }

        loop {
            self.skip_ws(&mut running);
            let (key, k_start, k_end) = self.parse_string()?;
            let k_reg = self.region(k_start, k_end);
            self.shape.add_all(&k_reg);
            running.add_all(&k_reg);
            self.skip_ws(&mut running);
            if self.raw.get(self.pos) != Some(&b':') {
                return Err(Refusal::new(
                    self.pos as u64,
                    "expected ':' after JSON object key",
                ));
            }
            let colon = self.pos;
            self.pos += 1;
            let c_reg = self.region(colon, self.pos);
            self.shape.add_all(&c_reg);
            running.add_all(&c_reg);

            let map_key = MapKey::String(key);
            if entries.contains_key(&map_key) {
                return Err(Refusal::new(k_start as u64, "duplicate key in JSON object"));
            }
            let val_start = self.pos;
            path.push(PathStep::key(field::OBJECT, map_key.clone()));
            let val_node = self.parse_value(depth + 1, &running, path)?;
            path.pop();
            entries.insert(
                map_key,
                FieldValue::Message(NodeRef::Hot(Arc::new(val_node))),
            );
            running.add_all(&self.region(val_start, self.pos));
            self.skip_ws(&mut running);

            match self.raw.get(self.pos) {
                Some(&b',') => {
                    let comma = self.pos;
                    self.pos += 1;
                    let r = self.region(comma, self.pos);
                    self.shape.add_all(&r);
                    running.add_all(&r);
                }
                Some(&b'}') => {
                    let close = self.pos;
                    self.pos += 1;
                    self.shape.add_all(&self.region(close, self.pos));
                    break;
                }
                _ => {
                    return Err(Refusal::new(
                        self.pos as u64,
                        "expected ',' or '}' in JSON object",
                    ));
                }
            }
        }

        let mut fields = BTreeMap::new();
        fields.insert(field::OBJECT, FieldValue::Map(Arc::new(entries)));
        Ok(ProtoNode::new(RedactionMode::None, fields, Vec::new()))
    }
}

fn parse_inner(bytes: &dyn Bytes) -> Result<View, Refusal> {
    let mut parser = Parser::new(bytes)?;
    let mut path = Vec::new();
    let mut framing = ByteRegion::new();
    let node = parser.parse_value(0, &framing, &mut path)?;
    parser.skip_ws(&mut framing);
    if parser.pos != parser.raw.len() {
        return Err(Refusal::new(
            parser.pos as u64,
            "trailing bytes after JSON value",
        ));
    }
    Ok(View {
        node,
        parts: parser.parts,
        shape: parser.shape,
        rest: parser.rest,
    })
}
