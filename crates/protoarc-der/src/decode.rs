// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bytes to a tree, following a [`Schema`].

use std::collections::BTreeMap;
use std::ops::Range;

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use protoarc_arcstar::{Decoded, Refusal, Span, StarPath, Step};
use protoarc_tree::{FieldValue, NodeRef, ProtoNode, RedactionMode};

use crate::content;
use crate::schema::{Field, Held, Leaf, Schema, Slot, Value};
use crate::scheme::{DerError, DerScheme, Tagged};
use crate::tag::{Head, TagId};

/// How many values can be inside each other, counting messages, lists, arms and held values.
pub(crate) const MAX_DEPTH: usize = 64;

/// Decodes `bytes`, the whole of one value of the type `desc` describes. `desc` must be borrowed
/// from `pool`.
///
/// - [`Decoded::spans`] has one span for each tag-length-value, each before its parts. An
///   explicit tag is outside the span of the value it tags. A CHOICE has no span but that of its
///   arm, and octets that no case selects have none but that of the OCTET STRING they are in.
/// - A path enters a held value with [`Step::Decoded`] and then the arm: `3!.1`.
/// - [`Refusal::at`] is the first octet that is wrong or missing: the tag of a value that is not
///   the one described, the end of the enclosing value if more was needed, the octet after a
///   value that should have been the last, or an octet of the content. For a tag or length that
///   is not well formed it is the octet after the part that was read.
/// - Values can be nested 64 deep. Input over 4 GiB is refused.
pub fn from_der(
    scheme: &DerScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    bytes: &[u8],
    mode: RedactionMode,
) -> Result<Decoded, DerError> {
    let schema = Schema::new(scheme, pool, desc)?;
    let mut decoder = Decoder {
        bytes,
        schema: &schema,
        mode,
        depth: 0,
        path: Vec::new(),
        spans: Vec::new(),
    };
    let node = decoder.root().map_err(DerError::Refused)?;
    Ok(Decoded {
        node,
        spans: decoder.spans,
    })
}

/// Checks that a value of the type `value` can have the content octets `content`. For a held
/// value that is so if an arm can: which one is selected depends on another element.
///
/// `schema` has passed its other checks. The reason says nothing of a position in `content`.
pub(crate) fn check_content(schema: &Schema, value: &Value, content: &[u8]) -> Result<(), String> {
    let decoder = |bytes| Decoder {
        bytes,
        schema,
        mode: RedactionMode::None,
        depth: 1,
        path: Vec::new(),
        spans: Vec::new(),
    };
    let (number, constructed) = match value {
        Value::Leaf(leaf) => {
            return content::decode(*leaf, content)
                .map(drop)
                .map_err(|(_, why)| why);
        }
        Value::Held(held) => {
            let takes = |arm: &Field| {
                let mut decoder = decoder(content);
                let decoded = decoder.arm(arm, 0..content.len());
                decoded.is_ok_and(|(_, end)| end == content.len())
            };
            return match schema.messages[held.message].fields.iter().any(takes) {
                true => Ok(()),
                false => Err("no arm of the held value takes it".into()),
            };
        }
        Value::Sequence(_) | Value::List { set: false, .. } => (16, true),
        Value::List { set: true, .. } => (17, true),
        Value::Choice(_) | Value::Any | Value::Raw => {
            return Err("content does not say what it is of".into());
        }
    };
    let mut bytes = Head::octets((false, number), constructed, content.len())?;
    bytes.extend_from_slice(content);
    // The content is all there is, so the value ends where it does.
    decoder(&bytes)
        .value(value, None, &BTreeMap::new(), 0..bytes.len())
        .map(drop)
        .map_err(|refusal| refusal.why)
}

struct Decoder<'a> {
    bytes: &'a [u8],
    schema: &'a Schema,
    mode: RedactionMode,
    depth: usize,
    path: Vec<Step>,
    spans: Vec<Span>,
}

/// The octets a value is in, from its first. It may end before they do.
type Room = Range<usize>;

impl<'a> Decoder<'a> {
    fn root(&mut self) -> Result<ProtoNode, Refusal> {
        let schema = self.schema;
        let room = 0..self.bytes.len();
        self.depth = 1;
        let (node, end) = match schema.root.value {
            Value::Choice(message) => self.choice(message, room.clone())?,
            Value::Sequence(message) => self.sequence(message, None, room.clone())?,
            _ => return Err(self.refuse(0, "the root is not a message")),
        };
        self.ends(end, room.end)?;
        Ok(node)
    }

    /// A refusal at byte `at`, for the value being decoded.
    fn refuse(&self, at: usize, why: impl Into<String>) -> Refusal {
        Refusal {
            at: at as u64,
            path: StarPath(self.path.clone()),
            why: why.into(),
        }
    }

    fn ends(&self, end: usize, room_end: usize) -> Result<(), Refusal> {
        match room_end - end {
            0 => Ok(()),
            left => Err(self.refuse(end, format!("{left} octets after the last value"))),
        }
    }

    /// Reads a tag and a length. The content is inside `room`.
    fn head(&self, room: &Room) -> Result<Head, Refusal> {
        let head = Head::read(&self.bytes[room.clone()])
            .map_err(|(at, why)| self.refuse(room.start + at, why))?;
        Ok(Head {
            tag: head.tag,
            content: room.start + head.content.start..room.start + head.content.end,
        })
    }

    /// Reads a tag and length that have to be `wanted`, and gives the content.
    fn expect(&self, wanted: TagId, constructed: bool, room: &Room) -> Result<Room, Refusal> {
        let head = self.head(room)?;
        if head.tag.id() != Some(wanted) {
            let class = if wanted.0 { "" } else { "UNIVERSAL " };
            let why = format!("tag {} where [{class}{}] was expected", head.tag, wanted.1);
            return Err(self.refuse(room.start, why));
        }
        if head.tag.constructed != constructed {
            let form = if constructed {
                "constructed"
            } else {
                "primitive"
            };
            let why = format!("tag {} on a value whose encoding is {form}", head.tag);
            return Err(self.refuse(room.start, why));
        }
        Ok(head.content)
    }

    /// [`Self::expect`] of the universal tag `number`, or of the implicit tag in its place, and
    /// records the span.
    fn enter(
        &mut self,
        number: u32,
        implicit: Option<u32>,
        constructed: bool,
        room: &Room,
    ) -> Result<Room, Refusal> {
        let wanted = implicit.map_or((false, number), |number| (true, number));
        let content = self.expect(wanted, constructed, room)?;
        self.span(room.start, &content);
        Ok(content)
    }

    fn span(&mut self, start: usize, content: &Room) {
        let bits = |octets: Room| octets.start as u64 * 8..octets.end as u64 * 8;
        self.spans.push(Span {
            path: StarPath(self.path.clone()),
            bits: bits(start..content.end),
            content: Some(bits(content.clone())),
        });
    }

    /// Decodes the value at the start of `room`, and gives where it ends. `siblings` are the
    /// fields before it, if it is in a SEQUENCE.
    fn slot(
        &mut self,
        slot: &Slot,
        siblings: &BTreeMap<u32, FieldValue>,
        room: Room,
    ) -> Result<(FieldValue, usize), Refusal> {
        if self.depth == MAX_DEPTH {
            let why = format!("values nested more than {MAX_DEPTH} deep");
            return Err(self.refuse(room.start, why));
        }
        self.depth += 1;
        let decoded = match slot.tagging {
            Tagged::Universal => self.value(&slot.value, None, siblings, room)?,
            Tagged::Implicit(number) => self.value(&slot.value, Some(number), siblings, room)?,
            Tagged::Explicit(number) => {
                let content = self.expect((true, number), true, &room)?;
                let after = content.end;
                let (value, end) = self.value(&slot.value, None, siblings, content)?;
                self.ends(end, after)?;
                (value, after)
            }
        };
        self.depth -= 1;
        Ok(decoded)
    }

    fn value(
        &mut self,
        value: &Value,
        implicit: Option<u32>,
        siblings: &BTreeMap<u32, FieldValue>,
        room: Room,
    ) -> Result<(FieldValue, usize), Refusal> {
        let message = |(node, end)| (FieldValue::Message(NodeRef::hot(node)), end);
        match value {
            Value::Sequence(index) => self.sequence(*index, implicit, room).map(message),
            Value::Choice(index) => self.choice(*index, room).map(message),
            Value::List { set, entry } => self.list(*set, entry, implicit, room),
            Value::Held(held) => self.held(held, implicit, siblings, room).map(message),
            Value::Leaf(leaf) => {
                let octets = self.enter(leaf.tag(), implicit, false, &room)?;
                let value = content::decode(*leaf, &self.bytes[octets.clone()])
                    .map_err(|(i, why)| self.refuse(octets.start + i, why))?;
                Ok((value, octets.end))
            }
            Value::Any => {
                let Head { tag, content } = self.head(&room)?;
                if let Some(why) = tag.not_der() {
                    return Err(self.refuse(room.start, format!("tag {tag}: {why}")));
                }
                self.span(room.start, &content);
                let whole = &self.bytes[room.start..content.end];
                Ok((FieldValue::bytes(whole), content.end))
            }
            Value::Raw => Ok((FieldValue::bytes(&self.bytes[room.clone()]), room.end)),
        }
    }

    fn sequence(
        &mut self,
        index: usize,
        implicit: Option<u32>,
        room: Room,
    ) -> Result<(ProtoNode, usize), Refusal> {
        let schema = self.schema;
        let content = self.enter(16, implicit, true, &room)?;
        let mut at = content.start;
        let mut fields = BTreeMap::new();
        for field in &schema.messages[index].fields {
            let here = at..content.end;
            if field.optional && (here.is_empty() || !field.tags.accept(self.head(&here)?.tag.id()))
            {
                continue;
            }
            self.path.push(Step::Field(field.number));
            let first = self.spans.len();
            let (value, end) = self.slot(&field.slot, &fields, here)?;
            // The element's own span comes before those of its parts.
            let content = self.spans.get(first).and_then(|span| span.content.clone());
            if let (Some(default), Some(content)) = (&field.default, content)
                && self.bytes[(content.start / 8) as usize..(content.end / 8) as usize] == **default
            {
                return Err(self.refuse(at, "the element's DEFAULT, which is left out"));
            }
            self.path.pop();
            keep(&mut fields, field, value);
            at = end;
        }
        self.ends(at, content.end)?;
        Ok((self.node(fields), content.end))
    }

    fn choice(&mut self, index: usize, room: Room) -> Result<(ProtoNode, usize), Refusal> {
        let schema = self.schema;
        // With one alternative there is nothing to choose, and a refusal can name it.
        let arm = match &schema.messages[index].fields[..] {
            [only] => only,
            arms => {
                let head = self.head(&room)?;
                let arm = arms.iter().find(|arm| arm.tags.accept(head.tag.id()));
                arm.ok_or_else(|| {
                    let why = format!("tag {} where no arm of the CHOICE has it", head.tag);
                    self.refuse(room.start, why)
                })?
            }
        };
        self.arm(arm, room)
    }

    /// A message with `arm` alone.
    fn arm(&mut self, arm: &Field, room: Room) -> Result<(ProtoNode, usize), Refusal> {
        self.path.push(Step::Field(arm.number));
        let (value, end) = self.slot(&arm.slot, &BTreeMap::new(), room)?;
        self.path.pop();
        let mut fields = BTreeMap::new();
        keep(&mut fields, arm, value);
        Ok((self.node(fields), end))
    }

    fn list(
        &mut self,
        set: bool,
        entry: &Slot,
        implicit: Option<u32>,
        room: Room,
    ) -> Result<(FieldValue, usize), Refusal> {
        let number = if set { 17 } else { 16 };
        let content = self.enter(number, implicit, true, &room)?;
        let mut entries = Vec::new();
        let mut last = content.start..content.start;
        // An entry takes two octets or more and a length is 32 bits, so the index does not wrap.
        for i in 0u32.. {
            let at = last.end;
            if at == content.end {
                break;
            }
            self.path.push(Step::Index(i));
            let (value, end) = self.slot(entry, &BTreeMap::new(), at..content.end)?;
            // One encoding is never the start of another, so plain order is DER's.
            if set && self.bytes[at..end] < self.bytes[last] {
                return Err(self.refuse(at, "a SET OF entry that sorts before the one before it"));
            }
            self.path.pop();
            entries.push(value);
            last = at..end;
        }
        Ok((FieldValue::repeated(entries), content.end))
    }

    fn held(
        &mut self,
        held: &Held,
        implicit: Option<u32>,
        siblings: &BTreeMap<u32, FieldValue>,
        room: Room,
    ) -> Result<(ProtoNode, usize), Refusal> {
        let schema = self.schema;
        let content = self.enter(Leaf::OctetString.tag(), implicit, false, &room)?;
        // The selector is required, so one that is not in the node is the empty default.
        let key: &[u8] = match siblings.get(&held.selected_by) {
            Some(FieldValue::Bytes(key)) => key,
            None => &[],
            Some(_) => return Err(self.refuse(room.start, "the selecting value is not bytes")),
        };
        let arm = schema
            .arm(held, key)
            .map_err(|why| self.refuse(room.start, why))?;
        self.path.push(Step::Decoded);
        let after = content.end;
        let (node, end) = self.arm(arm, content)?;
        self.ends(end, after)?;
        self.path.pop();
        Ok((node, after))
    }

    fn node(&self, fields: BTreeMap<u32, FieldValue>) -> ProtoNode {
        ProtoNode::new(self.mode, fields, Vec::new())
    }
}

/// Adds `value` unless it is a default that protoarc's canonical proto form leaves out.
fn keep(fields: &mut BTreeMap<u32, FieldValue>, field: &Field, value: FieldValue) {
    if !(field.implicit && is_default(&value)) {
        fields.insert(field.number, value);
    }
}

pub(crate) fn is_default(value: &FieldValue) -> bool {
    match value {
        FieldValue::Scalar(scalar) => scalar.is_default(),
        FieldValue::Bytes(bytes) => bytes.is_empty(),
        FieldValue::String(text) => text.is_empty(),
        FieldValue::Repeated(entries) => entries.is_empty(),
        _ => false,
    }
}
