// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A tree to bytes, following a [`Schema`]: the inverse of [`crate::decode`].

use buffa_descriptor::{DescriptorPool, DynamicMessage, MessageDescriptor};
use protoarc_arcstar::{StarPath, Step};
use protoarc_tree::{
    ChunkTreeConfig, FieldValue, NodeKind, ProtoNode, RedactionMode, Scalar,
    provisional_chunk_config,
};
use protoarc_wire::{EncodingScheme, SchemeError};

use crate::content;
use crate::decode::{MAX_DEPTH, from_der, is_default};
use crate::schema::{Field, Held, Leaf, Schema, Slot, Tags, Value};
use crate::scheme::{DerError, DerScheme, Tagged};
use crate::tag::{Head, TagId};

/// The most octets a DER value can have here: a length counts what follows a tag in 32 bits, and a
/// tag takes up to 6 octets. [`Head::octets`] holds each value to the exact bound.
const MAX_OCTETS: u64 = u32::MAX as u64 + 6;

/// Encodes `node`, a message of the type `desc` describes. `desc` must be borrowed from `pool`.
///
/// [`from_der`] decodes the result, in the redaction mode of `node`, to a node with the same root.
/// Every node it would not do so for is a [`DerError::Node`].
///
/// The only limit on the result is that of the format, 4 GiB, and a small node can reach it. Use
/// [`to_der_within`] for a node that is not trusted.
pub fn to_der(
    scheme: &DerScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
) -> Result<Vec<u8>, DerError> {
    to_der_within(scheme, pool, desc, node, MAX_OCTETS)
}

/// [`to_der`] for a result of up to `limit` octets.
///
/// A node with a longer one is a [`DerError::Node`] with the path of the value that passes the
/// limit, found before that value is copied. So `limit` bounds the time and the memory, however
/// often the node shares its parts.
pub fn to_der_within(
    scheme: &DerScheme,
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    node: &ProtoNode,
    limit: u64,
) -> Result<Vec<u8>, DerError> {
    let schema = Schema::new(scheme, pool, desc)?;
    let mut encoder = Encoder {
        schema: &schema,
        mode: node.mode(),
        chunks: provisional_chunk_config(),
        limit,
        written: 0,
        depth: 1,
        path: Vec::new(),
    };
    let body = match schema.root.value {
        Value::Choice(message) => encoder.choice(message, node)?,
        Value::Sequence(message) => encoder.sequence(message, node)?,
        _ => return Err(encoder.refuse("the root is not a message")),
    };
    encoder.tagged(schema.root.tagging, body)
}

struct Encoder<'a> {
    schema: &'a Schema,
    /// What every node has if it comes from `from_der`. The root depends on both.
    mode: RedactionMode,
    chunks: ChunkTreeConfig,
    limit: u64,
    /// Octets of the result so far: contents when they are copied from the node, and headers.
    written: u64,
    depth: usize,
    path: Vec<Step>,
}

/// A value before the tagging of its slot.
enum Body {
    /// Content octets, with the number of their universal tag and whether it is constructed.
    Content(u32, bool, Vec<u8>),
    /// The octets as they are. A scheme has no implicit tag on these.
    Whole(Vec<u8>),
}

impl<'a> Encoder<'a> {
    fn refuse(&self, why: impl Into<String>) -> DerError {
        DerError::Node {
            path: StarPath(self.path.clone()),
            why: why.into(),
        }
    }

    /// [`Self::refuse`] for a part of the value being encoded.
    fn within(&self, step: Step, why: String) -> DerError {
        let mut path = self.path.clone();
        path.push(step);
        DerError::Node {
            path: StarPath(path),
            why,
        }
    }

    /// Counts `len` more octets of the result, before they are made.
    fn count(&mut self, len: usize) -> Result<(), DerError> {
        let written = self.written.saturating_add(len as u64);
        if written > self.limit {
            return Err(self.refuse(format!("over the limit of {} octets", self.limit)));
        }
        self.written = written;
        Ok(())
    }

    fn unexpected(&self, value: &FieldValue, expected: &str) -> DerError {
        self.refuse(format!("{} where {expected} is expected", kind(value)))
    }

    /// Checks what the root of `node` depends on besides the values of `fields`.
    fn check(&mut self, node: &ProtoNode, fields: &[Field]) -> Result<(), DerError> {
        if node.kind() != NodeKind::Message {
            return Err(self.refuse("a bucket of a collection, not a message"));
        }
        if node.mode() != self.mode {
            let (mode, root) = (node.mode(), self.mode);
            return Err(self.refuse(format!("redaction mode {mode} under a root of mode {root}")));
        }
        if *node.chunk_config() != self.chunks {
            return Err(self.refuse("a chunk configuration that decoded nodes do not have"));
        }
        if let Some(field) = node.unknown().first() {
            self.path.push(Step::Field(field.field_number));
            return Err(self.refuse("an unknown field"));
        }
        let known = |number: &&u32| fields.iter().any(|field| field.number == **number);
        if let Some(number) = node.fields().keys().find(|number| !known(number)) {
            self.path.push(Step::Field(*number));
            return Err(self.refuse("the message has no such field"));
        }
        Ok(())
    }

    fn sequence(&mut self, index: usize, node: &ProtoNode) -> Result<Body, DerError> {
        let schema = self.schema;
        let fields = &schema.messages[index].fields;
        self.check(node, fields)?;
        let mut content = Vec::new();
        for field in fields {
            content.extend(self.field(field, node)?);
        }
        Ok(Body::Content(16, true, content))
    }

    fn choice(&mut self, index: usize, node: &ProtoNode) -> Result<Body, DerError> {
        let schema = self.schema;
        let fields = &schema.messages[index].fields;
        self.check(node, fields)?;
        let arm = match &fields[..] {
            // It can be a list that is not in the node because it is empty.
            [only] => only,
            arms => {
                let mut present = arms
                    .iter()
                    .filter(|arm| node.get_field(arm.number).is_some());
                match (present.next(), present.next()) {
                    (Some(arm), None) => arm,
                    _ => {
                        let count = node.fields().len();
                        return Err(self.refuse(format!("{count} arms of a CHOICE")));
                    }
                }
            }
        };
        let octets = self.field(arm, node)?;
        // The arm for any other tag takes only what `from_der` would not give to another one.
        if let ([_, ..], Tags::Any) = (&fields[1..], &arm.tags) {
            let place = |why| self.within(Step::Field(arm.number), why);
            let tag = Head::read(&octets).map_err(|(_, why)| place(why))?.tag;
            let first = fields.iter().find(|arm| arm.tags.accept(tag.id()));
            if let Some(other) = first.filter(|first| first.number != arm.number) {
                return Err(place(format!(
                    "tag {tag}, which another arm, {}, takes",
                    other.number
                )));
            }
        }
        Ok(Body::Whole(octets))
    }

    fn held(
        &mut self,
        held: &Held,
        node: &ProtoNode,
        siblings: &ProtoNode,
    ) -> Result<Body, DerError> {
        let schema = self.schema;
        // The selector is required, so one that is not in the node is the empty default.
        let key: &[u8] = match siblings.get_field(held.selected_by) {
            Some(FieldValue::Bytes(key)) => key,
            None => &[],
            Some(_) => return Err(self.refuse("the selecting value is not bytes")),
        };
        let arm = schema.arm(held, key).map_err(|why| self.refuse(why))?;
        self.path.push(Step::Decoded);
        self.check(node, &schema.messages[held.message].fields)?;
        if let Some(other) = node.fields().keys().find(|number| **number != arm.number) {
            let why = format!("arm {other} where {key:02x?} selects arm {}", arm.number);
            return Err(self.refuse(why));
        }
        let content = self.field(arm, node)?;
        self.path.pop();
        Ok(Body::Content(Leaf::OctetString.tag(), false, content))
    }

    /// The octets of a field of `node`: none if it is OPTIONAL and not there.
    fn field(&mut self, field: &Field, node: &ProtoNode) -> Result<Vec<u8>, DerError> {
        self.path.push(Step::Field(field.number));
        let absent;
        let value = match node.get_field(field.number) {
            Some(value) if field.implicit && is_default(value) => {
                return Err(self.refuse("a default in a field without presence, which is left out"));
            }
            Some(value) => value,
            None if field.optional => {
                self.path.pop();
                return Ok(Vec::new());
            }
            None => {
                absent = field
                    .implicit
                    .then_some(&field.slot.value)
                    .and_then(proto_default)
                    .ok_or_else(|| self.refuse("a required value is not there"))?;
                &absent
            }
        };
        let octets = self.slot(&field.slot, value, node, field.default.as_deref())?;
        self.path.pop();
        Ok(octets)
    }

    /// `siblings` is the message `value` is in. `default` is the content of its DEFAULT.
    fn slot(
        &mut self,
        slot: &Slot,
        value: &FieldValue,
        siblings: &ProtoNode,
        default: Option<&[u8]>,
    ) -> Result<Vec<u8>, DerError> {
        if self.depth == MAX_DEPTH {
            return Err(self.refuse(format!("values nested more than {MAX_DEPTH} deep")));
        }
        self.depth += 1;
        let body = self.value(&slot.value, value, siblings)?;
        self.depth -= 1;
        if let (Some(default), Body::Content(_, _, content)) = (default, &body)
            && content == default
        {
            return Err(self.refuse("the element's DEFAULT, which is left out"));
        }
        self.tagged(slot.tagging, body)
    }

    fn tagged(&mut self, tagging: Tagged, body: Body) -> Result<Vec<u8>, DerError> {
        let octets = match (body, tagging) {
            (Body::Content(_, constructed, content), Tagged::Implicit(number)) => {
                self.wrap((true, number), constructed, &content)?
            }
            (Body::Content(number, constructed, content), _) => {
                self.wrap((false, number), constructed, &content)?
            }
            (Body::Whole(octets), _) => octets,
        };
        match tagging {
            Tagged::Explicit(number) => self.wrap((true, number), true, &octets),
            Tagged::Universal | Tagged::Implicit(_) => Ok(octets),
        }
    }

    /// `content`, which is counted already, after its tag and length.
    fn wrap(&mut self, id: TagId, constructed: bool, content: &[u8]) -> Result<Vec<u8>, DerError> {
        let head = Head::octets(id, constructed, content.len()).map_err(|why| self.refuse(why))?;
        self.count(head.len())?;
        Ok([&head, content].concat())
    }

    fn value(
        &mut self,
        value: &Value,
        field: &FieldValue,
        siblings: &ProtoNode,
    ) -> Result<Body, DerError> {
        match value {
            Value::Sequence(index) => self.sequence(*index, self.message(field)?),
            Value::Choice(index) => self.choice(*index, self.message(field)?),
            Value::Held(held) => self.held(held, self.message(field)?, siblings),
            Value::List { set, entry } => {
                let FieldValue::Repeated(entries) = field else {
                    return Err(self.unexpected(field, "a list"));
                };
                self.list(*set, entry, entries, siblings)
            }
            Value::Leaf(leaf) => {
                let content = content::encode(*leaf, field)
                    .ok_or_else(|| self.unexpected(field, &format!("the value of {leaf:?}")))?
                    .map_err(|why| self.refuse(why))?;
                self.count(content.len())?;
                content::decode(*leaf, &content).map_err(|(_, why)| self.refuse(why))?;
                Ok(Body::Content(leaf.tag(), false, content.into_owned()))
            }
            Value::Any | Value::Raw => {
                let FieldValue::Bytes(octets) = field else {
                    return Err(self.unexpected(field, "bytes"));
                };
                if matches!(value, Value::Any) {
                    one_value(octets).map_err(|why| self.refuse(why))?;
                }
                self.count(octets.len())?;
                Ok(Body::Whole(octets.to_vec()))
            }
        }
    }

    fn message<'n>(&self, field: &'n FieldValue) -> Result<&'n ProtoNode, DerError> {
        match field {
            FieldValue::Message(node) => node.as_hot().map(|node| &**node),
            _ => None,
        }
        .ok_or_else(|| self.unexpected(field, "a message"))
    }

    fn list(
        &mut self,
        set: bool,
        entry: &Slot,
        entries: &[FieldValue],
        siblings: &ProtoNode,
    ) -> Result<Body, DerError> {
        let mut content = Vec::new();
        let mut last = Vec::new();
        for (i, value) in entries.iter().enumerate() {
            let i = u32::try_from(i).map_err(|_| self.refuse("a list of over 2^32 entries"))?;
            self.path.push(Step::Index(i));
            let octets = self.slot(entry, value, siblings, None)?;
            if set && octets < last {
                return Err(self.refuse("a SET OF entry that sorts before the one before it"));
            }
            self.path.pop();
            content.extend_from_slice(&octets);
            last = octets;
        }
        Ok(Body::Content(if set { 17 } else { 16 }, true, content))
    }
}

/// Checks that `octets` are what ANY takes: a value that DER can have, and nothing after it.
fn one_value(octets: &[u8]) -> Result<(), String> {
    let head = Head::read(octets).map_err(|(at, why)| format!("at octet {at} of an ANY: {why}"))?;
    if let Some(why) = head.tag.not_der() {
        return Err(format!("tag {} in an ANY: {why}", head.tag));
    }
    match octets.len() - head.content.end {
        0 => Ok(()),
        left => Err(format!("{left} octets after the value of an ANY")),
    }
}

/// What a field without presence means if it is not in the node. A message always has presence.
fn proto_default(value: &Value) -> Option<FieldValue> {
    match value {
        Value::Sequence(_) | Value::Choice(_) | Value::Held(_) => None,
        Value::List { .. } => Some(FieldValue::repeated(Vec::new())),
        Value::Leaf(Leaf::Boolean) => Some(FieldValue::Scalar(Scalar::Bool(false))),
        Value::Leaf(Leaf::Integer {
            signed: true,
            narrow32: true,
            ..
        }) => Some(FieldValue::Scalar(Scalar::Int32(0))),
        Value::Leaf(Leaf::Integer {
            signed: false,
            narrow32: true,
            ..
        }) => Some(FieldValue::Scalar(Scalar::Uint32(0))),
        Value::Leaf(Leaf::Integer {
            signed: true,
            narrow32: false,
            ..
        }) => Some(FieldValue::Scalar(Scalar::Int64(0))),
        Value::Leaf(Leaf::Integer {
            signed: false,
            narrow32: false,
            ..
        }) => Some(FieldValue::Scalar(Scalar::Uint64(0))),
        Value::Leaf(leaf) if leaf.is_text() => Some(FieldValue::string("")),
        Value::Leaf(_) | Value::Any | Value::Raw => Some(FieldValue::bytes([])),
    }
}

/// What `value` is, for an error.
fn kind(value: &FieldValue) -> String {
    match value {
        FieldValue::Scalar(scalar) => return format!("{scalar:?}"),
        FieldValue::Bytes(_) => "bytes",
        FieldValue::String(_) => "a string",
        FieldValue::Message(node) if node.as_hot().is_some() => "a message",
        FieldValue::Message(_)
        | FieldValue::ColdBytes(_)
        | FieldValue::ColdString(_)
        | FieldValue::ColdRepeated(_) => "a digest of a value that is not loaded",
        FieldValue::Repeated(_) => "a list",
        FieldValue::Map(_) => "a map",
        FieldValue::Stub(_) => "a hidden value",
        other => return format!("{other:?}"),
    }
    .into()
}

/// The rule numbers of [`SchemeError::NonCanonical`] are those of the proto wire schemes.
const NO_RULE: u8 = 0;

impl From<DerError> for SchemeError {
    fn from(error: DerError) -> Self {
        match error {
            DerError::Refused(refusal) => SchemeError::NonCanonical {
                // A position in a slice, or its end.
                offset: refusal.at as usize,
                rule: NO_RULE,
                detail: format!("path {:?}: {}", refusal.path.to_string(), refusal.why),
            },
            DerError::Lowering(_) | DerError::Node { .. } => {
                SchemeError::Unsupported(error.to_string())
            }
        }
    }
}

/// DER under this lowering (`protoarc.encoding.Der` `0.1.0`). A refusal by [`from_der`] is a
/// [`SchemeError::NonCanonical`] with rule 0, and everything else is
/// [`SchemeError::Unsupported`].
///
/// The name and version do not say which lowering this is. A root of a value decoded from DER that is
/// recorded somewhere needs both beside it, the version of the scheme and the
/// [`lowering_root`](protoarc_arcstar::lowering_root), to say how the bytes became the tree.
impl EncodingScheme for DerScheme {
    fn name(&self) -> &str {
        "protoarc.encoding.Der"
    }

    fn version(&self) -> &str {
        "0.1.0"
    }

    fn check(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
    ) -> Result<(), SchemeError> {
        // The mode changes the node's root, not what is accepted.
        from_der(self, pool, desc, bytes, RedactionMode::None)?;
        Ok(())
    }

    /// Always [`SchemeError::Unsupported`].
    fn encode(
        &self,
        _pool: &DescriptorPool,
        _desc: &MessageDescriptor,
        _msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        Err(SchemeError::Unsupported("DER from a DynamicMessage".into()))
    }

    fn encode_node(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        Ok(to_der(self, pool, desc, node)?)
    }
}
