//! Zero-`serde`, `#![forbid(unsafe_code)]` streaming UTF-8 JSON scanner and writer.
//!
//! Unescaped JSON strings are borrowed directly from `&'a [u8]` as `Cow::Borrowed(&'a str)`
//! without allocating a `String`. Escaped strings decode into `Cow::Owned`.

use std::borrow::Cow;

use bytes::{BufMut, BytesMut};

use crate::CodecError;

/// Streaming cursor over validated UTF-8 JSON bytes.
pub struct JsonScanner<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
    max_depth: usize,
}

impl<'a> JsonScanner<'a> {
    pub fn new(src: &'a [u8], max_depth: usize) -> Result<Self, CodecError> {
        std::str::from_utf8(src)?;
        Ok(Self {
            src,
            pos: 0,
            depth: 0,
            max_depth,
        })
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    pub fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    pub fn ensure_eof(&mut self) -> Result<(), CodecError> {
        self.skip_ws();
        if self.pos < self.src.len() {
            return Err(self.err(format!(
                "unexpected trailing byte 0x{:02x}",
                self.src[self.pos]
            )));
        }
        Ok(())
    }

    pub fn expect_byte(&mut self, expected: u8) -> Result<(), CodecError> {
        self.skip_ws();
        match self.src.get(self.pos) {
            Some(&b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(&b) => Err(self.err(format!(
                "expected '{}', found '{}'",
                expected as char, b as char
            ))),
            None => Err(self.err(format!("expected '{}', found EOF", expected as char))),
        }
    }

    pub fn enter_container(&mut self) -> Result<(), CodecError> {
        if self.depth >= self.max_depth {
            return Err(CodecError::MaxDepthExceeded {
                limit: self.max_depth,
            });
        }
        self.depth += 1;
        Ok(())
    }

    pub fn leave_container(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    pub fn parse_null(&mut self) -> Result<(), CodecError> {
        self.skip_ws();
        if self.src[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(())
        } else {
            Err(self.err("expected 'null'"))
        }
    }

    pub fn parse_bool(&mut self) -> Result<bool, CodecError> {
        self.skip_ws();
        if self.src[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.src[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(self.err("expected boolean ('true' or 'false')"))
        }
    }

    /// Parse a JSON string. Borrows directly from `self.src` when unescaped.
    pub fn parse_str(&mut self) -> Result<Cow<'a, str>, CodecError> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                let slice = std::str::from_utf8(&self.src[start..self.pos])?;
                self.pos += 1;
                return Ok(Cow::Borrowed(slice));
            }
            if b == b'\\' {
                return self.parse_escaped_str(start);
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            }
            self.pos += 1;
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_escaped_str(&mut self, start: usize) -> Result<Cow<'a, str>, CodecError> {
        let prefix = std::str::from_utf8(&self.src[start..self.pos])?;
        let mut out = String::with_capacity(prefix.len() + 16);
        out.push_str(prefix);

        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(Cow::Owned(out));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .src
                    .get(self.pos)
                    .ok_or_else(|| self.err("unterminated escape sequence"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.src[self.pos..].starts_with(b"\\u") {
                                return Err(self.err("missing low surrogate after high surrogate"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate"));
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| self.err("invalid unicode scalar value"))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(self.err("unexpected lone low surrogate"));
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| self.err("invalid unicode scalar value"))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err(format!("invalid escape '\\{}'", esc as char))),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            } else {
                let ch_start = self.pos;
                self.pos += 1;
                while self.pos < self.src.len()
                    && self.src[self.pos] != b'"'
                    && self.src[self.pos] != b'\\'
                    && self.src[self.pos] >= 0x20
                {
                    self.pos += 1;
                }
                out.push_str(std::str::from_utf8(&self.src[ch_start..self.pos])?);
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, CodecError> {
        if self.pos + 4 > self.src.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let hex = std::str::from_utf8(&self.src[self.pos..self.pos + 4])?;
        let val = u16::from_str_radix(hex, 16)
            .map_err(|_| self.err(format!("invalid hex escape '\\u{hex}'")))?;
        self.pos += 4;
        Ok(val)
    }

    /// Borrow the raw JSON number slice (e.g. `"-42"`, `"3.14e-2"`).
    pub fn parse_number_raw(&mut self) -> Result<&'a str, CodecError> {
        self.skip_ws();
        let start = self.pos;
        if self.pos < self.src.len() && self.src[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= self.src.len() || !self.src[self.pos].is_ascii_digit() {
            return Err(self.err("expected JSON number"));
        }
        if self.src[self.pos] == b'0' {
            self.pos += 1;
        } else {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.src.len() && self.src[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.src.len() || !self.src[self.pos].is_ascii_digit() {
                return Err(self.err("expected digit after decimal point"));
            }
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.src.len() && matches!(self.src[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.src.len() && matches!(self.src[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            if self.pos >= self.src.len() || !self.src[self.pos].is_ascii_digit() {
                return Err(self.err("expected digit in exponent"));
            }
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        Ok(std::str::from_utf8(&self.src[start..self.pos])?)
    }

    /// Skip any valid JSON value without allocating.
    pub fn skip_value(&mut self) -> Result<(), CodecError> {
        match self.peek() {
            Some(b'n') => self.parse_null(),
            Some(b't') | Some(b'f') => {
                let _ = self.parse_bool()?;
                Ok(())
            }
            Some(b'"') => {
                let _ = self.parse_str()?;
                Ok(())
            }
            Some(b'-') | Some(b'0'..=b'9') => {
                let _ = self.parse_number_raw()?;
                Ok(())
            }
            Some(b'[') => {
                self.enter_container()?;
                self.pos += 1;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(());
                }
                loop {
                    self.skip_value()?;
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            self.leave_container();
                            return Ok(());
                        }
                        _ => return Err(self.err("expected ',' or ']' in array")),
                    }
                }
            }
            Some(b'{') => {
                self.enter_container()?;
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(());
                }
                loop {
                    let _ = self.parse_str()?;
                    self.expect_byte(b':')?;
                    self.skip_value()?;
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            self.leave_container();
                            return Ok(());
                        }
                        _ => return Err(self.err("expected ',' or '}' in object")),
                    }
                }
            }
            _ => Err(self.err("expected JSON value")),
        }
    }

    pub fn err(&self, message: impl Into<String>) -> CodecError {
        CodecError::JsonSyntax {
            offset: self.pos,
            message: message.into(),
        }
    }
}

/// Fast-path JSON string writer into `BytesMut` (bulk copies clean runs).
pub fn write_json_str(out: &mut BytesMut, s: &str) {
    out.put_u8(b'"');
    let bytes = s.as_bytes();
    let mut chunk_start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0C => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1F => None, // handled below
            _ => continue,
        };
        if i > chunk_start {
            out.extend_from_slice(&bytes[chunk_start..i]);
        }
        if let Some(e) = esc {
            out.extend_from_slice(e);
        } else {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(b >> 4) as usize],
                HEX[(b & 0x0F) as usize],
            ]);
        }
        chunk_start = i + 1;
    }
    if chunk_start < bytes.len() {
        out.extend_from_slice(&bytes[chunk_start..]);
    }
    out.put_u8(b'"');
}

/// Standard base64 encoder (RFC 4648) for protobuf `bytes` fields in JSON.
pub fn encode_base64_into(out: &mut BytesMut, data: &[u8]) {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    out.put_u8(b'"');
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.put_u8(TABLE[((n >> 18) & 63) as usize]);
        out.put_u8(TABLE[((n >> 12) & 63) as usize]);
        out.put_u8(TABLE[((n >> 6) & 63) as usize]);
        out.put_u8(TABLE[(n & 63) as usize]);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.put_u8(TABLE[((n >> 18) & 63) as usize]);
        out.put_u8(TABLE[((n >> 12) & 63) as usize]);
        out.put_u8(b'=');
        out.put_u8(b'=');
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.put_u8(TABLE[((n >> 18) & 63) as usize]);
        out.put_u8(TABLE[((n >> 12) & 63) as usize]);
        out.put_u8(TABLE[((n >> 6) & 63) as usize]);
        out.put_u8(b'=');
    }
    out.put_u8(b'"');
}

/// Standard base64 decoder (RFC 4648, also accepts URL-safe `-`/`_`) for `bytes` fields.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => {
                return Err(CodecError::TypeMismatch {
                    field: "bytes".to_string(),
                    message: format!("invalid base64 byte 0x{b:02x}"),
                });
            }
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}
