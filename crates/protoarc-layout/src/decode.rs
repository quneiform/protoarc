// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bytes to a tree, following a [`Struct`].

use std::borrow::Cow;
use std::collections::BTreeMap;

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use protoarc_arcstar::{ByteSource, Decoded, Refusal, Span, StarPath, Step};
use protoarc_tree::{FieldValue, NodeRef, ProtoNode, RedactionMode, Scalar};

use crate::abi::{Leaf, Shape, Struct, UNIT_BITS, lay_out};
use crate::scheme::{LayoutError, LayoutScheme, Rules};

/// The most bytes asked of the source before the bytes ahead of them are known to exist.
const STEP: u64 = 4096;

/// Decodes the structure `desc` describes from the bytes of `src` at address `at`. `desc` must
/// be borrowed from `pool`.
///
/// - Under an ABI the structure is read whole; under a placement each placed field is read by
///   itself. Values come from one read of each byte, but a run longer than 4096 bytes is first
///   walked in steps to see that the source has it.
/// - [`Decoded::spans`] has every field and array entry, each before its parts, also a field that
///   the node leaves out because its value is the default. Its bits count
///   from the start of the structure, not from address 0: an address in bits does not fit in 64
///   bits for a kernel address. Inside a bit-field unit they count as [`offset_of`] does.
/// - [`Refusal::at`] is an address in the source, and its path is the innermost field or entry
///   that holds the byte. For padding, that is the structure around it.
///
/// [`offset_of`]: crate::offset_of
pub fn from_layout(
    scheme: &LayoutScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    src: &(impl ByteSource + ?Sized),
    at: u64,
    mode: RedactionMode,
) -> Result<Decoded, LayoutError> {
    let root = lay_out(scheme, pool, desc)?;
    if at.checked_add(root.bytes - 1).is_none() {
        return Err(LayoutError::Refused(Refusal {
            at,
            path: StarPath::default(),
            why: format!("{} bytes run past the last address", root.bytes),
        }));
    }
    let (big, high_first, whole, ignore_padding) = match &scheme.rules {
        // An order that is not stated here is one that `lay_out` found no use for.
        Rules::Abi(abi) => (
            abi.big == Some(true),
            abi.high_first == Some(true),
            true,
            abi.ignore_padding,
        ),
        Rules::Placed(_) => (false, false, false, false),
    };
    let mut decoder = Decoder {
        src,
        at,
        root: &root,
        big,
        high_first,
        whole,
        ignore_padding,
        mode,
        path: Vec::new(),
        spans: Vec::new(),
    };
    let node = decoder.root().map_err(LayoutError::Refused)?;
    Ok(Decoded {
        node,
        spans: decoder.spans,
    })
}

struct Decoder<'a, S: ByteSource + ?Sized> {
    src: &'a S,
    /// Address of the structure. The address of its last byte fits in a `u64`.
    at: u64,
    root: &'a Struct,
    big: bool,
    high_first: bool,
    /// Under an ABI: the layout accounts for every bit, so what is outside the fields is padding.
    whole: bool,
    /// Skip zero-padding validation on alignment holes and unused bit-field bits.
    ignore_padding: bool,
    mode: RedactionMode,
    path: Vec<Step>,
    spans: Vec<Span>,
}

/// Bytes already read, from byte `start` of the structure.
struct Window<'a> {
    start: u64,
    bytes: Cow<'a, [u8]>,
}

impl Window<'_> {
    /// `len` bytes from byte `start` of the structure. The layout keeps every field inside the
    /// run that was loaded for it.
    fn slice(&self, start: u64, len: u64) -> &[u8] {
        let from = (start - self.start) as usize;
        &self.bytes[from..from + len as usize]
    }
}

impl<'a, S: ByteSource + ?Sized> Decoder<'a, S> {
    fn root(&mut self) -> Result<ProtoNode, Refusal> {
        let window = match self.whole && !self.ignore_padding {
            true => Some(self.load(0, self.root.bytes)?),
            false => None,
        };
        self.message(self.root, 0, window.as_ref())
    }

    /// A refusal at byte `byte` of the structure, for the value being decoded.
    fn refuse(&self, byte: u64, why: impl Into<String>) -> Refusal {
        Refusal {
            at: self.at + byte,
            path: StarPath(self.path.clone()),
            why: why.into(),
        }
    }

    /// Reads `len` bytes from byte `start` of the structure.
    fn load(&self, start: u64, len: u64) -> Result<Window<'a>, Refusal> {
        // A length from the schema can be far beyond what the source has. Find that out before
        // anything of that length is allocated.
        if len > STEP {
            for step in (0..len).step_by(STEP as usize) {
                self.read(start + step, STEP.min(len - step))?;
            }
        }
        let bytes = self.read(start, len)?;
        Ok(Window { start, bytes })
    }

    fn read(&self, start: u64, len: u64) -> Result<Cow<'a, [u8]>, Refusal> {
        let wanted =
            usize::try_from(len).map_err(|_| self.refuse(start, "too long for this machine"))?;
        let refuse = |at: u64, why: String| Refusal {
            at,
            path: match at.checked_sub(self.at) {
                Some(byte) => path_to(self.root, byte),
                None => StarPath(self.path.clone()),
            },
            why,
        };
        let from = self.at + start;
        // A source does not know the path, so its refusal gets one here.
        let bytes = self
            .src
            .read(from, wanted)
            .map_err(|refusal| refuse(refusal.at, refusal.why))?;
        if bytes.len() != wanted {
            let why = format!("the source gave {} bytes for {len}", bytes.len());
            // The first missing byte. When there are too many, no byte is, and adding their
            // number could pass the last address.
            let at = match bytes.len() < wanted {
                true => from + bytes.len() as u64,
                false => from,
            };
            return Err(refuse(at, why));
        }
        Ok(bytes)
    }

    /// `base` is the bit offset of the message in the structure.
    fn message(
        &mut self,
        message: &Struct,
        base: u64,
        window: Option<&Window>,
    ) -> Result<ProtoNode, Refusal> {
        // The bit-fields of a unit come from one read.
        let loaded = match window {
            None if message.unit => Some(self.load(base / 8, message.bytes)?),
            _ => None,
        };
        let window = window.or(loaded.as_ref());
        let unit = (self.whole && message.unit).then_some(base);

        let mut fields = BTreeMap::new();
        let mut end = 0;
        for slot in &message.fields {
            self.padding(message, base, end..slot.at, window)?;
            self.path.push(Step::Field(slot.number));
            let value = self.value(&slot.shape, base + slot.at, unit, window)?;
            self.path.pop();
            if !(slot.implicit && is_default(&value)) {
                fields.insert(slot.number, value);
            }
            end = slot.at + slot.shape.bits();
        }
        self.padding(message, base, end..message.bytes * 8, window)?;
        Ok(ProtoNode::new(self.mode, fields, Vec::new()))
    }

    /// Refuses a bit that is set in `bits` of `message`, which no field covers.
    fn padding(
        &self,
        message: &Struct,
        base: u64,
        bits: std::ops::Range<u64>,
        window: Option<&Window>,
    ) -> Result<(), Refusal> {
        let (true, false, Some(window), false) =
            (self.whole, self.ignore_padding, window, bits.is_empty())
        else {
            return Ok(());
        };
        let unit = message.unit.then_some(base);
        let storage = bits.end - bits.start;
        let place = self.place(base + bits.start, storage, unit);
        let bytes = window.slice(place.start, place.len);
        let set = if message.unit {
            let stored = place.stored(bytes);
            (0..storage)
                .filter(|k| stored.bit(*k))
                .map(|k| stored.index(k))
                .min()
        } else {
            bytes.iter().position(|byte| *byte != 0)
        };
        match set {
            Some(i) => Err(self.refuse(place.start + i as u64, "nonzero padding")),
            None => Ok(()),
        }
    }

    /// `at` is the bit offset of the value in the structure, and `unit` that of the bit-field
    /// unit it is in.
    fn value(
        &mut self,
        shape: &Shape,
        at: u64,
        unit: Option<u64>,
        window: Option<&Window>,
    ) -> Result<FieldValue, Refusal> {
        self.spans.push(Span {
            path: StarPath(self.path.clone()),
            bits: at..at + shape.bits(),
            content: None,
        });
        match shape {
            Shape::Message(message) => {
                let node = self.message(message, at, window)?;
                Ok(FieldValue::Message(NodeRef::hot(node)))
            }
            Shape::Array { element, count } => {
                // Entries that are plain values are read together, others one by one. Either
                // way the entries built are never more than the bytes read.
                let loaded = match (window, &**element) {
                    (None, Shape::Leaf { .. }) => {
                        let place = self.place(at, shape.bits(), None);
                        Some(self.load(place.start, place.len)?)
                    }
                    _ => None,
                };
                let window = window.or(loaded.as_ref());
                let mut entries = Vec::new();
                for i in 0..*count {
                    self.path.push(Step::Index(i));
                    let entry_at = at + u64::from(i) * element.bits();
                    entries.push(self.value(element, entry_at, unit, window)?);
                    self.path.pop();
                }
                Ok(FieldValue::repeated(entries))
            }
            Shape::Leaf { leaf, storage } => {
                let place = self.place(at, *storage, unit);
                let loaded;
                let window = match window {
                    Some(window) => window,
                    None => {
                        loaded = self.load(place.start, place.len)?;
                        &loaded
                    }
                };
                let bytes = window.slice(place.start, place.len);
                match leaf {
                    Leaf::Raw => Ok(FieldValue::bytes(bytes)),
                    Leaf::Int {
                        bits,
                        signed,
                        narrow32,
                    } => integer(&place.stored(bytes), *bits, *storage, *signed, *narrow32)
                        .map_err(|(i, why)| self.refuse(place.start + i as u64, why)),
                }
            }
        }
    }

    /// Where the `storage` bits at bit offset `at` are held.
    fn place(&self, at: u64, storage: u64, unit: Option<u64>) -> Place {
        match unit {
            Some(base) => Place {
                start: base / 8,
                len: UNIT_BITS / 8,
                low: match self.high_first {
                    true => UNIT_BITS - (at - base) - storage,
                    false => at - base,
                },
                big: self.big,
            },
            None => Place {
                start: at / 8,
                len: (at + storage).div_ceil(8) - at / 8,
                low: at % 8,
                big: self.big,
            },
        }
    }
}

/// Bytes of the structure read as one number, and the position in it of a value's lowest bit.
struct Place {
    start: u64,
    len: u64,
    low: u64,
    big: bool,
}

impl Place {
    fn stored<'b>(&self, bytes: &'b [u8]) -> Stored<'b> {
        Stored {
            bytes,
            low: self.low,
            big: self.big,
        }
    }
}

struct Stored<'a> {
    bytes: &'a [u8],
    low: u64,
    big: bool,
}

impl Stored<'_> {
    /// Index of the byte that holds bit `k` of the value, bit 0 being the lowest.
    fn index(&self, k: u64) -> usize {
        let i = ((self.low + k) / 8) as usize;
        if self.big {
            self.bytes.len() - 1 - i
        } else {
            i
        }
    }

    fn bit(&self, k: u64) -> bool {
        self.bytes[self.index(k)] >> ((self.low + k) % 8) & 1 == 1
    }
}

/// The integer of `bits` bits held in `storage` bits, or the index of the first byte with a bit
/// above the width that is not what the width calls for.
fn integer(
    stored: &Stored,
    bits: u64,
    storage: u64,
    signed: bool,
    narrow32: bool,
) -> Result<FieldValue, (usize, String)> {
    let fill = signed && stored.bit(bits - 1);
    let wrong = (bits..storage).filter(|k| stored.bit(*k) != fill);
    if let Some(i) = wrong.map(|k| stored.index(k)).min() {
        let what = if signed { "its sign" } else { "zero" };
        return Err((i, format!("bits above the {bits} declared are not {what}")));
    }
    if bits > 64 {
        let mut out = vec![0u8; bits.div_ceil(8) as usize];
        for (i, byte) in out.iter_mut().rev().enumerate() {
            for j in 0..8 {
                let k = i as u64 * 8 + j;
                let bit = if k < bits { stored.bit(k) } else { fill };
                *byte |= u8::from(bit) << j;
            }
        }
        return Ok(FieldValue::Bytes(out.into()));
    }
    let start = if fill { u64::MAX } else { 0 };
    let value = (0..bits)
        .rev()
        .fold(start, |value, k| value << 1 | u64::from(stored.bit(k)));
    Ok(FieldValue::Scalar(match (signed, narrow32) {
        (true, true) => Scalar::Int32(value.cast_signed() as i32),
        (false, true) => Scalar::Uint32(value as u32),
        (true, false) => Scalar::Int64(value.cast_signed()),
        (false, false) => Scalar::Uint64(value),
    }))
}

/// Whether protoarc's canonical proto form leaves `value` out of an implicit-presence field. A
/// message never is, and neither is an array, which always has entries.
fn is_default(value: &FieldValue) -> bool {
    match value {
        FieldValue::Scalar(scalar) => scalar.is_default(),
        FieldValue::Bytes(bytes) => bytes.is_empty(),
        _ => false,
    }
}

/// The path of the innermost value that holds part of byte `byte` of the structure, not looking
/// inside a bit-field unit.
fn path_to(root: &Struct, byte: u64) -> StarPath {
    let mut path = Vec::new();
    let mut message = root;
    // The byte's bits, from the start of `message`.
    let Some((mut low, mut high)) = byte
        .checked_mul(8)
        .and_then(|low| Some((low, low.checked_add(8)?)))
    else {
        return StarPath(path);
    };
    while !message.unit {
        let slot = message
            .fields
            .iter()
            .find(|slot| slot.at < high && low < slot.at + slot.shape.bits());
        let Some(slot) = slot else { break };
        path.push(Step::Field(slot.number));
        low = low.saturating_sub(slot.at);
        high -= slot.at;
        let mut shape = &slot.shape;
        if let Shape::Array { element, .. } = shape {
            let entry = low / element.bits();
            path.push(Step::Index(entry as u32));
            low -= entry * element.bits();
            high -= entry * element.bits();
            shape = element;
        }
        match shape {
            Shape::Message(inner) => message = inner,
            Shape::Leaf { .. } | Shape::Array { .. } => break,
        }
    }
    StarPath(path)
}
