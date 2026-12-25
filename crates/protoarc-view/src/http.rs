// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! An HTTP/1.1 request (RFC 9112), as a view.
//!
//! ```proto
//! message Request {
//!   string method = 1;
//!   bytes target = 2;
//!   repeated Header headers = 3;   // as sent, in order
//!   bytes body = 4;
//! }
//! message Header { string name = 1; bytes value = 2; }
//! ```
//!
//! Programs that read HTTP are known to disagree about some requests. Those are refused: a length together with chunks, two lengths, a line that ends without a
//! carriage return, a folded header, space before a colon, chunk extensions, trailers, bytes after the
//! end. That is about where a request ends. What a target or a Host means is not checked.

use std::collections::BTreeMap;
use std::ops::Range;

use protoarc_tree::{FieldPath, FieldValue, NodeRef, PathStep, ProtoNode, RedactionMode};

use crate::{ByteRegion, Bytes, Derived, Part, Piece, Read, Refusal, Traced, View};

pub const METHOD: u32 = 1;
pub const TARGET: u32 = 2;
pub const HEADERS: u32 = 3;
pub const BODY: u32 = 4;
pub const NAME: u32 = 1;
pub const VALUE: u32 = 2;

/// The most that the request line and the headers can take together.
pub const MOST_HEAD: u64 = 16 << 10;

/// Path of a header's name or value.
pub fn header(index: usize, field: u32) -> FieldPath {
    FieldPath::new(vec![
        PathStep::index(HEADERS, index),
        PathStep::field(field),
    ])
}

pub fn request(bytes: &dyn Bytes) -> Read<View> {
    let traced = Traced::new(bytes);
    let outcome = parse(&traced);
    Read {
        outcome,
        read: traced.into_region(),
    }
}

/// The body, in one run also when it was sent in chunks.
pub fn body<'a>(bytes: &'a dyn Bytes) -> Result<Derived<'a>, Refusal> {
    let head = head(bytes)?;
    let (content, pieces, end) = content(bytes, &head)?;
    let decided = match head.length {
        Length::Chunks => end,
        _ => head.end,
    };
    let decided = bytes.read_region(0..decided * 8);
    Derived::new(bytes, content, pieces, decided)
}

struct Line {
    name: Range<u64>,
    /// Between the colon and the line's end.
    field: Range<u64>,
    value: Range<u64>,
}

struct Head {
    method: Range<u64>,
    target: Range<u64>,
    headers: Vec<Line>,
    /// The first byte after the empty line.
    end: u64,
    length: Length,
}

enum Length {
    None,
    Stated(u64),
    Chunks,
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// From `at` on, the bytes that `takes` accepts, and the first that it does not.
fn run(
    bytes: &dyn Bytes,
    at: u64,
    most: u64,
    takes: impl Fn(u8) -> bool,
) -> Result<(Range<u64>, u8), Refusal> {
    let mut end = at;
    loop {
        if end - at > most {
            return Err(Refusal::new(end, "too long"));
        }
        if !bytes.has(end + 1) {
            return Err(Refusal::new(end, "the request ends here"));
        }
        let byte = bytes.read(end..end + 1)?[0];
        if !takes(byte) {
            return Ok((at..end, byte));
        }
        end += 1;
    }
}

fn expect(bytes: &dyn Bytes, at: u64, wanted: &[u8]) -> Result<u64, Refusal> {
    let end = at + wanted.len() as u64;
    if !bytes.has(end) || bytes.read(at..end)?[..] != *wanted {
        let why = format!("not \"{}\"", wanted.escape_ascii());
        return Err(Refusal::new(at, why));
    }
    Ok(end)
}

fn head(bytes: &dyn Bytes) -> Result<Head, Refusal> {
    let (method, _) = run(bytes, 0, 32, is_token)?;
    if method.is_empty() {
        return Err(Refusal::new(0, "no method"));
    }
    let at = expect(bytes, method.end, b" ")?;
    let (target, _) = run(bytes, at, MOST_HEAD, |byte| byte.is_ascii_graphic())?;
    if target.is_empty() {
        return Err(Refusal::new(at, "no target"));
    }
    let mut at = expect(bytes, target.end, b" HTTP/1.1\r\n")?;
    let mut headers: Vec<Line> = Vec::new();
    let (mut hosts, mut length) = (0, Length::None);
    loop {
        if at > MOST_HEAD {
            return Err(Refusal::new(at, "too many headers"));
        }
        let (name, _) = run(bytes, at, MOST_HEAD, is_token)?;
        if name.is_empty() {
            let end = expect(bytes, at, b"\r\n")?;
            if hosts != 1 {
                return Err(Refusal::new(at, format!("{hosts} Host headers")));
            }
            return Ok(Head {
                method,
                target,
                headers,
                end,
                length,
            });
        }
        let start = expect(bytes, name.end, b":")?;
        let visible = |byte: u8| byte == b'\t' || (byte >= b' ' && byte != 0x7f);
        let (field, _) = run(bytes, start, MOST_HEAD, visible)?;
        at = expect(bytes, field.end, b"\r\n")?;
        let text = bytes.read(field.clone())?;
        let blank = |byte: &&u8| matches!(byte, b' ' | b'\t');
        let before = text.iter().take_while(blank).count();
        let after = text[before..].iter().rev().take_while(blank).count();
        let value = field.start + before as u64..field.end - after as u64;
        let content = &text[before..text.len() - after];
        let named = bytes.read(name.clone())?.to_ascii_lowercase();
        let twice = || Refusal::new(name.start, "a second statement of the body's length");
        match &named[..] {
            b"host" => hosts += 1,
            b"content-length" => {
                let digits = (1..=15).contains(&content.len())
                    && content.iter().all(u8::is_ascii_digit)
                    && (content.len() == 1 || content[0] != b'0');
                if !digits {
                    return Err(Refusal::new(value.start, "not a length"));
                }
                if !matches!(length, Length::None) {
                    return Err(twice());
                }
                let number = content.iter().fold(0, |n, c| n * 10 + u64::from(c - b'0'));
                length = Length::Stated(number);
            }
            b"transfer-encoding" => {
                if !content.eq_ignore_ascii_case(b"chunked") {
                    return Err(Refusal::new(
                        value.start,
                        "a transfer coding other than chunked",
                    ));
                }
                if !matches!(length, Length::None) {
                    return Err(twice());
                }
                length = Length::Chunks;
            }
            _ => {}
        }
        headers.push(Line { name, field, value });
    }
}

/// The body, its pieces, and where the request ends.
fn content(bytes: &dyn Bytes, head: &Head) -> Result<(Vec<u8>, Vec<Piece>, u64), Refusal> {
    let head_bits = 0..head.end * 8;
    match head.length {
        Length::None => Ok((Vec::new(), Vec::new(), head.end)),
        Length::Stated(len) => {
            let from = head.end..head.end.saturating_add(len);
            if !bytes.has(from.end) {
                return Err(Refusal::new(bytes.len(), "shorter than its stated length"));
            }
            let content = bytes.read(from.clone())?.into_owned();
            let end = from.end;
            let piece = Piece {
                bytes: 0..len,
                from,
                unit: (1, 1),
                because: bytes.read_region(head_bits),
            };
            Ok((content, if len == 0 { vec![] } else { vec![piece] }, end))
        }
        Length::Chunks => {
            let (mut content, mut pieces, mut at) = (Vec::new(), Vec::new(), head.end);
            loop {
                let (digits, _) = run(bytes, at, 8, |byte| byte.is_ascii_hexdigit())?;
                let text = bytes.read(digits.clone())?;
                if text.is_empty() || (text.len() > 1 && text[0] == b'0') {
                    return Err(Refusal::new(at, "not the size of a chunk"));
                }
                let size = text.iter().fold(0, |n, &c| {
                    n << 4 | u64::from((c as char).to_digit(16).expect("a hex digit"))
                });
                let start = expect(bytes, digits.end, b"\r\n")?;
                if size == 0 {
                    let end = expect(bytes, start, b"\r\n")?;
                    return Ok((content, pieces, end));
                }
                let end = start.saturating_add(size);
                if !bytes.has(end) {
                    return Err(Refusal::new(bytes.len(), "in the middle of a chunk"));
                }
                let first = content.len() as u64;
                content.extend_from_slice(&bytes.read(start..end)?);
                pieces.push(Piece {
                    bytes: first..first + size,
                    from: start..end,
                    unit: (1, 1),
                    // Which bytes a chunk has depends on every size up to its own. The chunks between
                    // those are in here too: without them this has as many runs as there are chunks, for
                    // each chunk.
                    because: bytes.read_region(0..start * 8),
                });
                at = expect(bytes, end, b"\r\n")?;
            }
        }
    }
}

fn parse(bytes: &Traced<'_>) -> Result<View, Refusal> {
    let head = head(bytes)?;
    let (body, pieces, end) = content(bytes, &head)?;
    if bytes.byte(end)?.is_some() {
        return Err(Refusal::new(end, "bytes after the end"));
    }

    let bits = |range: &Range<u64>| range.start * 8..range.end * 8;
    // A delimited format is read from the start: a line end added anywhere before would move the rest.
    let part = |range: &Range<u64>, up_to: u64| Part {
        carrier: bytes.carrier(bits(range)),
        read: bytes.read_region(0..up_to * 8),
    };
    let ascii = |range: &Range<u64>| -> Result<String, Refusal> {
        let text = bytes.read(range.clone())?.into_owned();
        String::from_utf8(text).map_err(|_| Refusal::new(range.start, "not text"))
    };
    let mut parts = BTreeMap::new();
    let mut fields = BTreeMap::new();
    fields.insert(METHOD, FieldValue::string(ascii(&head.method)?));
    parts.insert(
        FieldPath::fields(&[METHOD]),
        part(&head.method, head.method.end + 1),
    );
    fields.insert(TARGET, FieldValue::bytes(bytes.read(head.target.clone())?));
    parts.insert(
        FieldPath::fields(&[TARGET]),
        part(&head.target, head.target.end + 1),
    );

    let mut rest = ByteRegion::new();
    let mut headers = Vec::new();
    for (index, line) in head.headers.iter().enumerate() {
        let mut entry = BTreeMap::from([(NAME, FieldValue::string(ascii(&line.name)?))]);
        parts.insert(header(index, NAME), part(&line.name, line.name.end + 1));
        // Empty bytes without presence are not in a tree.
        if !line.value.is_empty() {
            entry.insert(VALUE, FieldValue::bytes(bytes.read(line.value.clone())?));
        }
        parts.insert(header(index, VALUE), part(&line.value, line.field.end + 2));
        rest.add_all(&bytes.carrier(line.field.start * 8..line.value.start * 8));
        rest.add_all(&bytes.carrier(line.value.end * 8..line.field.end * 8));
        headers.push(message(entry));
    }
    fields.insert(HEADERS, FieldValue::repeated(headers));

    // Any byte could have been a line's end.
    let mut shape = bytes.read_region(0..head.end * 8);
    let mut place = Part::default();
    for piece in &pieces {
        place.carrier.add_all(&bytes.carrier(bits(&piece.from)));
    }
    place.read = bytes.read_region(0..end * 8);
    if let Length::Chunks = head.length {
        // How a body is cut into chunks is not in the message.
        let mut at = head.end;
        for next in pieces.iter().map(|piece| &piece.from).chain([&(end..end)]) {
            rest.add_all(&bytes.carrier(at * 8..next.start * 8));
            shape.add_all(&bytes.read_region(at * 8..next.start * 8));
            at = next.end;
        }
    }
    shape.add_all(&bytes.read_region(end * 8..end * 8 + 1));
    if !body.is_empty() {
        fields.insert(BODY, FieldValue::bytes(body));
    }
    parts.insert(FieldPath::fields(&[BODY]), place);

    Ok(View {
        node: ProtoNode::new(RedactionMode::None, fields, Vec::new()),
        parts,
        shape,
        rest,
    })
}

fn message(fields: BTreeMap<u32, FieldValue>) -> FieldValue {
    let node = ProtoNode::new(RedactionMode::None, fields, Vec::new());
    FieldValue::Message(NodeRef::hot(node))
}
