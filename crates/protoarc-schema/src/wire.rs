//! The protobuf wire format, written for derived types: varints, tags, length-delimited
//! payloads, and the field codecs the derive's generated code calls.
//!
//! Encoding is canonical for the types the derive supports: fields in ascending tag order
//! (the derive sorts them), implicit-presence scalars and enums omitted at their default,
//! repeated scalars and enums packed, a message field always written when present.
//!
//! Decoding accepts any field order, packed or unpacked repeated scalars, and skips unknown
//! fields (they are not kept, so re-encoding drops them). It refuses what a canonical encoder
//! never writes and the Rust type cannot hold: a singular message field or one data-enum
//! variant given twice (protobuf would merge the two), an enum number the Rust enum has no variant for, a data enum with no
//! variant set, and nesting deeper than [`MAX_DECODE_DEPTH`].

use thiserror::Error;

use crate::info::ValueKind;

/// The deepest message nesting [`crate::Schema::decode`] follows, as `protoarc-wire` bounds
/// its own decoder.
pub const MAX_DECODE_DEPTH: usize = 100;

/// A protobuf wire type. Groups (3 and 4) are not supported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    Len = 2,
    Fixed32 = 5,
}

impl WireType {
    fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Varint),
            1 => Some(Self::Fixed64),
            2 => Some(Self::Len),
            5 => Some(Self::Fixed32),
            _ => None,
        }
    }
}

/// Where in a message a decode failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldAt {
    pub message: &'static str,
    pub field_number: u32,
}

/// Why a derived type could not be decoded.
#[non_exhaustive]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("unexpected end of input")]
    UnexpectedEof,
    #[error("varint longer than 10 bytes")]
    VarintOverflow,
    #[error("invalid field number {0}")]
    InvalidFieldNumber(u64),
    #[error("field {field_number}: unsupported wire type {wire_type}")]
    UnsupportedWireType { field_number: u32, wire_type: u8 },
    #[error("{}#{}: expected wire type {expected:?}, got {actual:?}", .at.message, .at.field_number)]
    WireTypeMismatch {
        at: FieldAt,
        expected: WireType,
        actual: WireType,
    },
    #[error("{}#{}: invalid UTF-8 in a string field", .at.message, .at.field_number)]
    InvalidUtf8 { at: FieldAt },
    #[error("{}#{}: enum {enum_name} has no value {number}", .at.message, .at.field_number)]
    UnknownEnumNumber {
        at: FieldAt,
        enum_name: &'static str,
        number: i32,
    },
    #[error("{}#{}: a singular message field appears twice", .at.message, .at.field_number)]
    DuplicateMessageField { at: FieldAt },
    #[error("{message}: no variant of its oneof is set")]
    NoVariant { message: &'static str },
    #[error("message nesting deeper than {MAX_DECODE_DEPTH}")]
    DepthExceeded,
}

// ── Writing ────────────────────────────────────────────────────────────────────────────────

pub fn put_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn put_tag(field_number: u32, wire_type: WireType, out: &mut Vec<u8>) {
    put_varint((u64::from(field_number) << 3) | wire_type as u64, out);
}

pub fn put_len_delimited(payload: &[u8], out: &mut Vec<u8>) {
    put_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

// ── Reading ────────────────────────────────────────────────────────────────────────────────

/// A cursor over one message's bytes.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub fn read_varint(&mut self) -> Result<u64, DecodeError> {
        let mut value = 0u64;
        for i in 0..10 {
            let Some((&byte, rest)) = self.rest.split_first() else {
                return Err(DecodeError::UnexpectedEof);
            };
            self.rest = rest;
            // The tenth byte may carry only the top bit of a u64.
            if i == 9 && byte > 1 {
                return Err(DecodeError::VarintOverflow);
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(DecodeError::VarintOverflow)
    }

    /// The next field's number and wire type, or `None` at the end of the message.
    pub fn next_tag(&mut self) -> Result<Option<(u32, WireType)>, DecodeError> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let tag = self.read_varint()?;
        let field_number = tag >> 3;
        if field_number == 0 || field_number > u64::from(MAX_FIELD_NUMBER) {
            return Err(DecodeError::InvalidFieldNumber(field_number));
        }
        let field_number = field_number as u32;
        let raw = (tag & 7) as u8;
        let wire_type = WireType::from_raw(raw).ok_or(DecodeError::UnsupportedWireType {
            field_number,
            wire_type: raw,
        })?;
        Ok(Some((field_number, wire_type)))
    }

    pub fn read_len_delimited(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.read_varint()?;
        let len = usize::try_from(len).map_err(|_| DecodeError::UnexpectedEof)?;
        if len > self.rest.len() {
            return Err(DecodeError::UnexpectedEof);
        }
        let (payload, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(payload)
    }

    fn take(&mut self, n: usize) -> Result<(), DecodeError> {
        if n > self.rest.len() {
            return Err(DecodeError::UnexpectedEof);
        }
        self.rest = &self.rest[n..];
        Ok(())
    }

    /// Skip an unknown field's payload.
    pub fn skip(&mut self, wire_type: WireType) -> Result<(), DecodeError> {
        match wire_type {
            WireType::Varint => self.read_varint().map(drop),
            WireType::Fixed64 => self.take(8),
            WireType::Len => self.read_len_delimited().map(drop),
            WireType::Fixed32 => self.take(4),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }
}

/// The largest protobuf field number.
pub const MAX_FIELD_NUMBER: u32 = (1 << 29) - 1;

// ── Values ─────────────────────────────────────────────────────────────────────────────────

/// A type one element of a derived field can hold: a supported scalar, a derived message or
/// a derived enum. The derive implements it for every type it describes.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be a field of a derived schema",
    note = "supported: u32, u64, i32, i64, bool, String, Vec<u8>, and types with #[derive(Schema)]; \
            wrap them in Option<T> or Vec<T>. Floats are refused: use an integer in fixed units."
)]
pub trait ProtoValue: Sized {
    /// What the descriptor says this element is.
    const KIND: ValueKind;
    /// The wire type of one element, unpacked.
    const WIRE_TYPE: WireType;
    /// `true` where the element is written even at its default (messages).
    const ALWAYS_WRITTEN: bool;

    /// `true` at the implicit-presence default (0, `false`, empty); never for a message.
    fn is_default(&self) -> bool;
    /// Write the element's payload (for [`WireType::Len`], with its length).
    fn put_payload(&self, out: &mut Vec<u8>);
    /// Read one element's payload of wire type [`Self::WIRE_TYPE`].
    fn read_payload(
        reader: &mut Reader<'_>,
        at: FieldAt,
        depth: usize,
    ) -> Result<Self, DecodeError>;
    /// The value of a singular field that is absent on the wire.
    fn absent(depth: usize) -> Result<Self, DecodeError>;
}

macro_rules! varint_value {
    ($ty:ty, $kind:ident, $to_wire:expr, $from_wire:expr) => {
        impl ProtoValue for $ty {
            const KIND: ValueKind = ValueKind::Scalar(crate::info::ScalarKind::$kind);
            const WIRE_TYPE: WireType = WireType::Varint;
            const ALWAYS_WRITTEN: bool = false;

            fn is_default(&self) -> bool {
                *self == <$ty>::default()
            }
            fn put_payload(&self, out: &mut Vec<u8>) {
                let to_wire: fn($ty) -> u64 = $to_wire;
                put_varint(to_wire(*self), out);
            }
            fn read_payload(
                reader: &mut Reader<'_>,
                _at: FieldAt,
                _depth: usize,
            ) -> Result<Self, DecodeError> {
                let from_wire: fn(u64) -> $ty = $from_wire;
                Ok(from_wire(reader.read_varint()?))
            }
            fn absent(_depth: usize) -> Result<Self, DecodeError> {
                Ok(<$ty>::default())
            }
        }
    };
}

// int32 and int64 are written as the two's-complement u64 (a negative value takes 10 bytes);
// a decoder keeps the low bits, as protobuf does.
varint_value!(u32, Uint32, |v| u64::from(v), |w| w as u32);
varint_value!(u64, Uint64, |v| v, |w| w);
varint_value!(i32, Int32, |v| i64::from(v) as u64, |w| w as i32);
varint_value!(i64, Int64, |v| v as u64, |w| w as i64);
varint_value!(bool, Bool, |v| u64::from(v), |w| w != 0);

impl ProtoValue for String {
    const KIND: ValueKind = ValueKind::Scalar(crate::info::ScalarKind::String);
    const WIRE_TYPE: WireType = WireType::Len;
    const ALWAYS_WRITTEN: bool = false;

    fn is_default(&self) -> bool {
        self.is_empty()
    }
    fn put_payload(&self, out: &mut Vec<u8>) {
        put_len_delimited(self.as_bytes(), out);
    }
    fn read_payload(
        reader: &mut Reader<'_>,
        at: FieldAt,
        _depth: usize,
    ) -> Result<Self, DecodeError> {
        let bytes = reader.read_len_delimited()?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| DecodeError::InvalidUtf8 { at })
    }
    fn absent(_depth: usize) -> Result<Self, DecodeError> {
        Ok(String::new())
    }
}

impl ProtoValue for Vec<u8> {
    const KIND: ValueKind = ValueKind::Scalar(crate::info::ScalarKind::Bytes);
    const WIRE_TYPE: WireType = WireType::Len;
    const ALWAYS_WRITTEN: bool = false;

    fn is_default(&self) -> bool {
        self.is_empty()
    }
    fn put_payload(&self, out: &mut Vec<u8>) {
        put_len_delimited(self, out);
    }
    fn read_payload(
        reader: &mut Reader<'_>,
        _at: FieldAt,
        _depth: usize,
    ) -> Result<Self, DecodeError> {
        Ok(reader.read_len_delimited()?.to_vec())
    }
    fn absent(_depth: usize) -> Result<Self, DecodeError> {
        Ok(Vec::new())
    }
}

/// Decode a derived message's body one level deeper, refusing past [`MAX_DECODE_DEPTH`].
pub fn deeper(depth: usize) -> Result<usize, DecodeError> {
    let next = depth + 1;
    if next > MAX_DECODE_DEPTH {
        return Err(DecodeError::DepthExceeded);
    }
    Ok(next)
}

// ── Field codecs the derive calls ──────────────────────────────────────────────────────────

fn expect(at: FieldAt, expected: WireType, actual: WireType) -> Result<(), DecodeError> {
    if expected == actual {
        Ok(())
    } else {
        Err(DecodeError::WireTypeMismatch {
            at,
            expected,
            actual,
        })
    }
}

/// A plain field: skipped at its default unless it is a message.
pub fn encode_singular<T: ProtoValue>(field_number: u32, value: &T, out: &mut Vec<u8>) {
    if T::ALWAYS_WRITTEN || !value.is_default() {
        put_tag(field_number, T::WIRE_TYPE, out);
        value.put_payload(out);
    }
}

/// An `Option<T>` field: written whenever it is `Some`, default or not.
pub fn encode_optional<T: ProtoValue>(field_number: u32, value: &Option<T>, out: &mut Vec<u8>) {
    if let Some(value) = value {
        put_tag(field_number, T::WIRE_TYPE, out);
        value.put_payload(out);
    }
}

/// A `Vec<T>` field: packed when the element is a varint, one record per element otherwise.
pub fn encode_repeated<T: ProtoValue>(field_number: u32, values: &[T], out: &mut Vec<u8>) {
    if values.is_empty() {
        return;
    }
    if T::WIRE_TYPE == WireType::Len {
        for value in values {
            put_tag(field_number, WireType::Len, out);
            value.put_payload(out);
        }
        return;
    }
    let mut packed = Vec::new();
    for value in values {
        value.put_payload(&mut packed);
    }
    put_tag(field_number, WireType::Len, out);
    put_len_delimited(&packed, out);
}

/// Read a singular or optional field's occurrence into `slot`. A scalar given twice keeps
/// the last value, as protobuf does; a message given twice is refused (see the module docs).
pub fn decode_singular<T: ProtoValue>(
    slot: &mut Option<T>,
    wire_type: WireType,
    reader: &mut Reader<'_>,
    at: FieldAt,
    depth: usize,
) -> Result<(), DecodeError> {
    expect(at, T::WIRE_TYPE, wire_type)?;
    if T::ALWAYS_WRITTEN && slot.is_some() {
        return Err(DecodeError::DuplicateMessageField { at });
    }
    *slot = Some(T::read_payload(reader, at, depth)?);
    Ok(())
}

/// A singular field's value once the message is read: its value, or its absent value.
pub fn finish_singular<T: ProtoValue>(slot: Option<T>, depth: usize) -> Result<T, DecodeError> {
    match slot {
        Some(value) => Ok(value),
        None => T::absent(depth),
    }
}

/// Read a repeated field's occurrence, packed or not, onto `values`.
pub fn decode_repeated<T: ProtoValue>(
    values: &mut Vec<T>,
    wire_type: WireType,
    reader: &mut Reader<'_>,
    at: FieldAt,
    depth: usize,
) -> Result<(), DecodeError> {
    if wire_type == WireType::Len && T::WIRE_TYPE != WireType::Len {
        let mut packed = Reader::new(reader.read_len_delimited()?);
        while !packed.is_empty() {
            values.push(T::read_payload(&mut packed, at, depth)?);
        }
        return Ok(());
    }
    expect(at, T::WIRE_TYPE, wire_type)?;
    values.push(T::read_payload(reader, at, depth)?);
    Ok(())
}

/// Read one variant message's body bytes for a data enum.
pub fn read_variant<'a>(
    wire_type: WireType,
    reader: &mut Reader<'a>,
    at: FieldAt,
) -> Result<&'a [u8], DecodeError> {
    expect(at, WireType::Len, wire_type)?;
    reader.read_len_delimited()
}
