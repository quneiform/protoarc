// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A message descriptor and a [`DerScheme`] put together: what to expect in the bytes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use buffa::EnumValue;
use buffa::editions::FieldPresence;
use buffa_descriptor::generated::descriptor::feature_set;
use buffa_descriptor::{
    DescriptorPool, FieldDescriptor, FieldKind, MessageDescriptor, ScalarType, SingularKind,
};
use protoarc_arcstar::{BytesKind, DerForm, Holds, Int, Kind, field_facts, is_bit_unit};
use protoarc_tree::FieldValue;

use crate::content;
use crate::decode::{MAX_DEPTH, check_content};
use crate::scheme::{DerError, DerScheme, Tagged};
use crate::tag::TagId;

/// The most tags the CHOICEs of one schema can take from their arms, all together. A CHOICE has a set
/// of the tags of all its arms, so a wide one that is an arm of many others is in the sets of all of
/// them. Without a limit that is the square of the size of the schema.
const MAX_TAGS: usize = 1 << 20;

pub(crate) struct Schema {
    pub messages: Vec<Message>,
    pub root: Slot,
}

pub(crate) struct Message {
    name: String,
    form: Form,
    /// In the order declared.
    pub fields: Vec<Field>,
    /// Index in `fields` by number.
    by_number: HashMap<u32, usize>,
    /// The first of `fields` that is [`Value::Raw`].
    raw: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Sequence,
    Choice,
    /// The arms of a value held in octets.
    Held,
}

pub(crate) struct Field {
    pub number: u32,
    /// The element may be left out.
    pub optional: bool,
    /// Content octets of the DEFAULT, which is left out.
    pub default: Option<Vec<u8>>,
    /// The proto field has no presence: a default value is not in the node.
    pub implicit: bool,
    /// The tags the element can start with.
    pub tags: Tags,
    pub slot: Slot,
}

/// A value with its tagging.
pub(crate) struct Slot {
    pub tagging: Tagged,
    pub value: Value,
}

/// A message is an index into [`Schema::messages`].
pub(crate) enum Value {
    Sequence(usize),
    Choice(usize),
    List {
        set: bool,
        entry: Box<Slot>,
    },
    Held(Held),
    Leaf(Leaf),
    Any,
    /// The octets there are, without a tag.
    Raw,
}

pub(crate) struct Held {
    pub message: usize,
    /// Number of the sibling whose value selects the arm.
    pub selected_by: u32,
    /// Arm number by selecting value.
    pub cases: BTreeMap<Vec<u8>, u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Leaf {
    Boolean,
    /// 1 to 64 bits (`narrow32` selects `Scalar::Uint32` / `Scalar::Int32` for 32-bit proto types).
    Integer {
        bits: u32,
        signed: bool,
        narrow32: bool,
    },
    /// Bytes in the tree: as many as `(bits, signed)` gives if stated, and the content octets if not.
    WideInteger(Option<(u32, bool)>),
    OctetString,
    ObjectId,
    BitString,
    UtcTime,
    GeneralizedTime,
    // Text in the tree.
    Utf8String,
    NumericString,
    PrintableString,
    Ia5String,
    VisibleString,
    // Content octets in the tree.
    TeletexString,
    UniversalString,
    BmpString,
}

/// The tags of a CHOICE are kept once, for the CHOICE and all fields of its type.
#[derive(Clone)]
pub(crate) enum Tags {
    Any,
    Of(Rc<BTreeSet<TagId>>),
}

/// The tags of the CHOICEs seen so far.
struct Choices {
    /// By the index of its message.
    tags: Vec<ChoiceTags>,
    /// How many tags were taken from arms, which [`MAX_TAGS`] limits.
    taken: usize,
}

/// Progress on the tags of a CHOICE.
enum ChoiceTags {
    Unknown,
    /// Its arms are being looked at, so finding it again is a loop.
    Started,
    /// With how many CHOICEs are inside each other, itself among them.
    Known(Tags, usize),
}

impl Leaf {
    pub fn tag(self) -> u32 {
        match self {
            Leaf::Boolean => 1,
            Leaf::Integer { .. } | Leaf::WideInteger(_) => 2,
            Leaf::BitString => 3,
            Leaf::OctetString => 4,
            Leaf::ObjectId => 6,
            Leaf::UtcTime => 23,
            Leaf::GeneralizedTime => 24,
            Leaf::Utf8String => 12,
            Leaf::NumericString => 18,
            Leaf::PrintableString => 19,
            Leaf::TeletexString => 20,
            Leaf::Ia5String => 22,
            Leaf::VisibleString => 26,
            Leaf::UniversalString => 28,
            Leaf::BmpString => 30,
        }
    }

    /// The form a field of this type states.
    fn form(self) -> DerForm {
        match self {
            Leaf::Boolean => DerForm::BOOLEAN,
            Leaf::Integer { .. } | Leaf::WideInteger(_) => DerForm::INTEGER,
            Leaf::OctetString => DerForm::OCTET_STRING,
            Leaf::ObjectId | Leaf::BitString | Leaf::UtcTime | Leaf::GeneralizedTime => {
                DerForm::DER_FORM_UNSPECIFIED
            }
            Leaf::Utf8String => DerForm::UTF8_STRING,
            Leaf::NumericString => DerForm::NUMERIC_STRING,
            Leaf::PrintableString => DerForm::PRINTABLE_STRING,
            Leaf::Ia5String => DerForm::IA5_STRING,
            Leaf::VisibleString => DerForm::VISIBLE_STRING,
            Leaf::TeletexString => DerForm::TELETEX_STRING,
            Leaf::UniversalString => DerForm::UNIVERSAL_STRING,
            Leaf::BmpString => DerForm::BMP_STRING,
        }
    }

    /// Whether the value is a string in the tree.
    pub fn is_text(self) -> bool {
        matches!(
            self,
            Leaf::Utf8String
                | Leaf::NumericString
                | Leaf::PrintableString
                | Leaf::Ia5String
                | Leaf::VisibleString
        )
    }
}

impl Tags {
    pub fn accept(&self, tag: Option<TagId>) -> bool {
        match (self, tag) {
            (Tags::Any, _) => true,
            (Tags::Of(tags), Some(tag)) => tags.contains(&tag),
            (Tags::Of(_), None) => false,
        }
    }

    fn overlap(&self, other: &Tags) -> bool {
        match (self, other) {
            (Tags::Of(tags), Tags::Of(others)) => !tags.is_disjoint(others),
            _ => true,
        }
    }
}

impl Schema {
    /// The arm of a held value that the selecting value `key` picks.
    pub fn arm(&self, held: &Held, key: &[u8]) -> Result<&Field, String> {
        let message = &self.messages[held.message];
        let arm = match held.cases.get(key) {
            Some(number) => message.by_number.get(number).copied(),
            None => message.raw,
        };
        arm.map(|arm| &message.fields[arm])
            .ok_or_else(|| format!("no case for the selecting value {key:02x?}"))
    }

    /// `desc` must be borrowed from `pool`. Every message it reaches is checked.
    pub fn new(
        scheme: &DerScheme,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
    ) -> Result<Self, DerError> {
        Self::build(scheme, pool, desc).map_err(DerError::Lowering)
    }

    fn build(
        scheme: &DerScheme,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
    ) -> Result<Self, String> {
        for (name, rules) in &scheme.rules {
            let desc = pool
                .message_by_name(name)
                .ok_or_else(|| format!("the schema has no message {name}"))?;
            for number in rules.keys().filter(|number| **number != 0) {
                if desc.field(*number).is_none() {
                    return Err(format!("{name}: there is no field {number}"));
                }
            }
        }
        let mut builder = Builder {
            scheme,
            pool,
            found: HashMap::new(),
            queue: Vec::new(),
        };
        let root = Slot {
            tagging: Tagged::Universal,
            value: builder.unstated(desc)?,
        };
        let mut messages = Vec::new();
        while let Some(&(desc, form)) = builder.queue.get(messages.len()) {
            messages.push(builder.message(desc, form)?);
        }
        let mut schema = Self { messages, root };
        schema.set_tags()?;
        for message in &schema.messages {
            schema
                .check(message)
                .map_err(|why| format!("{}: {why}", message.name))?;
        }
        // Last, since it decodes with the schema.
        for message in &schema.messages {
            for field in &message.fields {
                schema
                    .check_default(field)
                    .map_err(|why| format!("{} field {}: {why}", message.name, field.number))?;
            }
        }
        Ok(schema)
    }

    fn set_tags(&mut self) -> Result<(), String> {
        let mut choices = Choices {
            tags: self.messages.iter().map(|_| ChoiceTags::Unknown).collect(),
            taken: 0,
        };
        for i in 0..self.messages.len() {
            // Also for the root and the entries of lists, which are in no field's slot.
            if self.messages[i].form == Form::Choice {
                self.choice_tags(i, &mut choices, 0)?;
            }
            for j in 0..self.messages[i].fields.len() {
                let (tags, _) = self.tags(&self.messages[i].fields[j].slot, &mut choices, 0)?;
                self.messages[i].fields[j].tags = tags;
            }
        }
        Ok(())
    }

    /// The tags a value can start with, and how many CHOICEs are inside each other before there is
    /// a tag. `choices` has both for each CHOICE seen so far. `depth` is the number of CHOICEs being
    /// looked at.
    fn tags(
        &self,
        slot: &Slot,
        choices: &mut Choices,
        depth: usize,
    ) -> Result<(Tags, usize), String> {
        let id = match (slot.tagging, &slot.value) {
            (Tagged::Implicit(number) | Tagged::Explicit(number), _) => (true, number),
            (Tagged::Universal, Value::Choice(message)) => {
                return self.choice_tags(*message, choices, depth);
            }
            (Tagged::Universal, Value::Any | Value::Raw) => return Ok((Tags::Any, 0)),
            (Tagged::Universal, Value::Sequence(_) | Value::List { set: false, .. }) => (false, 16),
            (Tagged::Universal, Value::List { set: true, .. }) => (false, 17),
            (Tagged::Universal, Value::Held(_)) => (false, Leaf::OctetString.tag()),
            (Tagged::Universal, Value::Leaf(leaf)) => (false, leaf.tag()),
        };
        Ok((Tags::Of(Rc::new(BTreeSet::from([id]))), 0))
    }

    fn choice_tags(
        &self,
        index: usize,
        choices: &mut Choices,
        depth: usize,
    ) -> Result<(Tags, usize), String> {
        let message = &self.messages[index];
        let too_deep = || {
            let name = &message.name;
            format!("{name}: CHOICEs nested more than {MAX_DEPTH} deep")
        };
        match &choices.tags[index] {
            ChoiceTags::Known(tags, height) => return Ok((tags.clone(), *height)),
            ChoiceTags::Started => {
                return Err(format!("{}: a CHOICE that holds itself", message.name));
            }
            ChoiceTags::Unknown if depth == MAX_DEPTH => return Err(too_deep()),
            ChoiceTags::Unknown => choices.tags[index] = ChoiceTags::Started,
        }
        // `None` once an arm takes any tag.
        let mut all = Some(BTreeSet::new());
        let mut height = 1;
        for arm in &message.fields {
            let (tags, inner) = self.tags(&arm.slot, choices, depth + 1)?;
            height = height.max(1 + inner);
            all = match (all, tags) {
                (Some(mut all), Tags::Of(tags)) => {
                    choices.taken += tags.len();
                    if choices.taken > MAX_TAGS {
                        return Err(format!(
                            "{}: the CHOICEs up to this one have over {MAX_TAGS} tags in all",
                            message.name
                        ));
                    }
                    all.extend(tags.iter().copied());
                    Some(all)
                }
                _ => None,
            };
        }
        // One seen before, from further out, is not looked at again.
        if height > MAX_DEPTH {
            return Err(too_deep());
        }
        let all = all.map_or(Tags::Any, |all| Tags::Of(Rc::new(all)));
        choices.tags[index] = ChoiceTags::Known(all.clone(), height);
        Ok((all, height))
    }

    /// What takes more than one field to see.
    fn check(&self, message: &Message) -> Result<(), String> {
        let fields = &message.fields;
        match message.form {
            Form::Sequence => {
                for (i, field) in fields.iter().enumerate() {
                    if let Value::Held(held) = &field.slot.value {
                        self.check_held(held, &fields[..i])
                            .map_err(|why| format!("field {}: {why}", field.number))?;
                    }
                    if !field.optional {
                        continue;
                    }
                    // What can follow if this one is left out, or if it is there.
                    let rest = &fields[i + 1..];
                    let last = rest.iter().position(|next| !next.optional);
                    for next in &rest[..last.map_or(rest.len(), |last| last + 1)] {
                        same_tag(field, next)?;
                    }
                }
            }
            Form::Choice => {
                // An ANY, or a CHOICE that has one at any depth.
                let takes_any = |arm: &Field| matches!(arm.tags, Tags::Any);
                let (last, before) = fields.split_last().ok_or("a CHOICE without an arm")?;
                if let Some(arm) = before.iter().find(|arm| takes_any(arm)) {
                    return Err(format!(
                        "arm {} takes any tag, which only the last one can",
                        arm.number
                    ));
                }
                // A last arm that is an ANY takes the tags that are left. One that is a CHOICE has
                // arms of its own, which could have the tag of an arm before it.
                let rest = matches!(last.slot.value, Value::Any) && takes_any(last);
                let apart = if rest { before } else { fields };
                let mut arms: HashMap<TagId, &Field> = HashMap::new();
                for arm in apart {
                    let Tags::Of(tags) = &arm.tags else {
                        // It is the last one, and overlaps every other.
                        before.iter().try_for_each(|other| same_tag(other, arm))?;
                        continue;
                    };
                    for tag in tags.iter() {
                        if let Some(other) = arms.insert(*tag, arm) {
                            same_tag(other, arm)?;
                        }
                    }
                }
            }
            Form::Held => {}
        }
        Ok(())
    }

    /// Content that no value has would be accepted and never found.
    fn check_default(&self, field: &Field) -> Result<(), String> {
        match &field.default {
            Some(content) => check_content(self, &field.slot.value, content)
                .map_err(|why| format!("its default is not a value of its type: {why}")),
            None => Ok(()),
        }
    }

    fn check_held(&self, held: &Held, before: &[Field]) -> Result<(), String> {
        let number = held.selected_by;
        let selector = before.iter().find(|field| field.number == number);
        let is_bytes = |field: &&Field| match field.slot.value {
            Value::Leaf(leaf) => {
                !leaf.is_text() && !matches!(leaf, Leaf::Boolean | Leaf::Integer { .. })
            }
            _ => false,
        };
        if selector.filter(is_bytes).is_none_or(|field| field.optional) {
            return Err(format!(
                "selected by field {number}, which is not a required bytes value before it"
            ));
        }
        let arms = &self.messages[held.message];
        for (key, arm) in &held.cases {
            if let Some(Value::Leaf(
                leaf @ (Leaf::WideInteger(Some(_)) | Leaf::UniversalString | Leaf::BmpString),
            )) = selector.map(|field| &field.slot.value)
            {
                check_key(*leaf, key).map_err(|why| format!("the case {key:02x?}: {why}"))?;
            }
            match arms.by_number.get(arm).map(|arm| &arms.fields[*arm]) {
                None => {
                    return Err(format!(
                        "the case {key:02x?} names arm {arm}, which is missing"
                    ));
                }
                Some(field) if matches!(field.slot.value, Value::Raw) => {
                    return Err(format!(
                        "the case {key:02x?} names arm {arm}, which has no form"
                    ));
                }
                Some(_) => {}
            }
        }
        let named: HashSet<u32> = held.cases.values().copied().collect();
        let mut rest = None;
        for arm in &arms.fields {
            let number = arm.number;
            if matches!(arm.slot.value, Value::Raw) {
                if let Some(other) = rest.replace(number) {
                    return Err(format!(
                        "arms {other} and {number} both take what no case names"
                    ));
                }
            } else if !named.contains(&number) {
                return Err(format!("no case names arm {number}"));
            }
        }
        Ok(())
    }
}

/// Checks that a selector of type `leaf` can have the value `key` in the tree. The content of an
/// INTEGER is not that value, and as a key it would never be found.
fn check_key(leaf: Leaf, key: &[u8]) -> Result<(), String> {
    let value = FieldValue::bytes(key);
    let content = content::encode(leaf, &value).ok_or("the selecting value is not bytes")??;
    content::decode(leaf, &content)
        .map(drop)
        .map_err(|(_, why)| why)
}

fn same_tag(a: &Field, b: &Field) -> Result<(), String> {
    match a.tags.overlap(&b.tags) {
        true => Err(format!(
            "fields {} and {} can start with the same tag",
            a.number, b.number
        )),
        false => Ok(()),
    }
}

struct Builder<'a> {
    scheme: &'a DerScheme,
    pool: &'a DescriptorPool,
    /// Index in `queue` by full name.
    found: HashMap<&'a str, usize>,
    queue: Vec<(&'a MessageDescriptor, Form)>,
}

impl<'a> Builder<'a> {
    /// The message where no field states its form.
    fn unstated(&mut self, desc: &'a MessageDescriptor) -> Result<Value, String> {
        match self.own_form(desc) {
            Some(DerForm::CHOICE) => Ok(Value::Choice(self.reach(desc, Form::Choice)?)),
            _ => Ok(Value::Sequence(self.reach(desc, Form::Sequence)?)),
        }
    }

    /// The form stated for the message itself.
    fn own_form(&self, desc: &MessageDescriptor) -> Option<DerForm> {
        let rules = self.scheme.rules.get(desc.full_name())?;
        rules.get(&0).map(|rule| rule.form)
    }

    /// Index of `desc`, which has to have one form wherever it is.
    fn reach(&mut self, desc: &'a MessageDescriptor, form: Form) -> Result<usize, String> {
        let name = desc.full_name();
        let both = |other| format!("{name} is both {other:?} and {form:?}");
        let own = self.own_form(desc).map(|own| match own {
            DerForm::CHOICE => Form::Choice,
            _ => Form::Sequence,
        });
        if let Some(own) = own.filter(|own| *own != form) {
            return Err(both(own));
        }
        if let Some(&index) = self.found.get(name) {
            let other = self.queue[index].1;
            return if other == form {
                Ok(index)
            } else {
                Err(both(other))
            };
        }
        self.queue.push((desc, form));
        self.found.insert(name, self.queue.len() - 1);
        Ok(self.queue.len() - 1)
    }

    fn message(&mut self, desc: &'a MessageDescriptor, form: Form) -> Result<Message, String> {
        let name = desc.full_name();
        let in_message = |why: String| format!("{name}: {why}");
        if is_bit_unit(desc).map_err(|e| e.to_string())? {
            return Err(in_message("bit-fields have no DER form".into()));
        }
        if form != Form::Sequence {
            one_alternative(desc, form).map_err(in_message)?;
        }
        let mut fields = Vec::with_capacity(desc.fields().len());
        for field in desc.fields() {
            let built = self
                .field(desc, field, form)
                .map_err(|why| format!("{name}.{}: {why}", field.name()))?;
            fields.push(built);
        }
        let numbers = fields.iter().enumerate();
        Ok(Message {
            name: name.into(),
            form,
            by_number: numbers.map(|(i, field)| (field.number, i)).collect(),
            raw: fields
                .iter()
                .position(|field| matches!(field.slot.value, Value::Raw)),
            fields,
        })
    }

    fn field(
        &mut self,
        desc: &MessageDescriptor,
        field: &FieldDescriptor,
        within: Form,
    ) -> Result<Field, String> {
        let facts = field_facts(field)
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        if facts.fixed_count.is_some() || facts.counted_by.is_some() {
            return Err("a DER list states no count".into());
        }
        let rules = self.scheme.rules.get(desc.full_name());
        let rule = rules
            .and_then(|rules| rules.get(&field.number()))
            .ok_or("the lowering has no entry for it")?;
        let facts = facts.kind.as_ref();
        let value = match (field.kind(), rule.form) {
            (FieldKind::Map { .. }, _) => return Err("a map has no DER form".into()),
            (FieldKind::List(kind), DerForm::SEQUENCE_OF | DerForm::SET_OF) => Value::List {
                set: rule.form == DerForm::SET_OF,
                entry: Box::new(self.entry(kind, facts)?),
            },
            (FieldKind::Singular(SingularKind::Message(index)), form) => {
                let desc = self.pool.message(index);
                self.message_value(desc, facts, form, within)?
            }
            (FieldKind::Singular(kind), form) => scalar_value(kind, facts, form, within)?,
            (FieldKind::List(_), form) => {
                return Err(format!("a repeated field with the form {form:?}"));
            }
        };
        if matches!(value, Value::Raw) && rule.tagging != Tagged::Universal {
            return Err("octets without a form cannot be tagged".into());
        }
        let oneof = field
            .oneof_index()
            .and_then(|index| desc.oneofs().get(usize::from(index)));
        if within == Form::Sequence && oneof.is_some_and(|oneof| !oneof.is_synthetic()) {
            return Err("a oneof is a CHOICE, which is a message of its own".into());
        }
        // buffa gives every message field explicit presence, unless its label is `required`. What
        // was declared is in the word `optional` in proto3, and in a feature in an edition.
        let file = self.pool.file_containing_symbol(desc.full_name());
        let file = file.ok_or("no file declares its message")?;
        let optional = match field.kind() {
            FieldKind::Singular(SingularKind::Message(_))
                if file.syntax.as_deref() == Some("proto3") =>
            {
                oneof.is_some_and(|oneof| oneof.is_synthetic())
            }
            _ => field.presence() == FieldPresence::Explicit && !legacy_required(field),
        };
        let optional = optional && within == Form::Sequence;
        if rule.default.is_some() && !optional {
            return Err("a default on what is not an OPTIONAL element of a SEQUENCE".into());
        }
        Ok(Field {
            number: field.number(),
            optional,
            default: rule.default.clone(),
            implicit: field.presence() == FieldPresence::Implicit,
            tags: Tags::Any,
            slot: Slot {
                tagging: rule.tagging,
                value,
            },
        })
    }

    fn message_value(
        &mut self,
        desc: &'a MessageDescriptor,
        facts: Option<&Kind>,
        form: DerForm,
        within: Form,
    ) -> Result<Value, String> {
        match (facts, form) {
            (None, DerForm::SEQUENCE) => Ok(Value::Sequence(self.reach(desc, Form::Sequence)?)),
            (None, DerForm::CHOICE) => Ok(Value::Choice(self.reach(desc, Form::Choice)?)),
            (Some(Kind::Holds(holds)), DerForm::OCTET_STRING) if within == Form::Sequence => {
                Ok(Value::Held(self.held(desc, holds)?))
            }
            (Some(Kind::Holds(_)), DerForm::OCTET_STRING) => {
                Err("a held value has no sibling to select it outside a SEQUENCE".into())
            }
            (Some(Kind::Holds(_)), form) => Err(format!("a held value with the form {form:?}")),
            (None, form) => Err(format!("a message with the form {form:?}")),
            (Some(_), _) => Err("these facts are not for a message".into()),
        }
    }

    fn held(&mut self, desc: &'a MessageDescriptor, holds: &Holds) -> Result<Held, String> {
        let mut cases = BTreeMap::new();
        for case in &holds.cases {
            let key = &case.key;
            if cases.insert(key.to_vec(), case.arm).is_some() {
                return Err(format!("the case {key:02x?} is there twice"));
            }
        }
        Ok(Held {
            message: self.reach(desc, Form::Held)?,
            selected_by: holds.selected_by,
            cases,
        })
    }

    /// An entry of a list. The lowering has no place for its tagging and form.
    fn entry(&mut self, kind: SingularKind, facts: Option<&Kind>) -> Result<Slot, String> {
        let value = match (kind, facts) {
            (SingularKind::Message(index), None) => self.unstated(self.pool.message(index))?,
            (SingularKind::Message(_), Some(_)) => {
                return Err("these facts are not for list entries".into());
            }
            _ => Value::Leaf(
                stated_type(kind, facts)?.ok_or("nothing says which type the entries have")?,
            ),
        };
        Ok(Slot {
            tagging: Tagged::Universal,
            value,
        })
    }
}

/// Whether an edition's field is declared required. A file cannot make that its default.
fn legacy_required(field: &FieldDescriptor) -> bool {
    field
        .options()
        .and_then(|options| options.features.field_presence)
        .is_some_and(|presence| presence == feature_set::FieldPresence::LEGACY_REQUIRED)
}

/// A CHOICE has one oneof with all fields, or only a repeated field. A held message has the oneof.
fn one_alternative(desc: &MessageDescriptor, form: Form) -> Result<(), String> {
    let list = matches!(desc.fields(), [field] if matches!(field.kind(), FieldKind::List(_)));
    let oneof = |field: &FieldDescriptor| {
        let index = field.oneof_index()?;
        let oneof = desc.oneofs().get(usize::from(index))?;
        (!oneof.is_synthetic()).then_some(index)
    };
    let first = desc.fields().first().and_then(oneof);
    let one = first.is_some() && desc.fields().iter().all(|field| oneof(field) == first);
    match form {
        _ if one => Ok(()),
        Form::Choice if list => Ok(()),
        Form::Choice => Err("a CHOICE has one oneof with every field, or one list".into()),
        _ => Err("a held message has one oneof with every field".into()),
    }
}

fn scalar_value(
    kind: SingularKind,
    facts: Option<&Kind>,
    form: DerForm,
    within: Form,
) -> Result<Value, String> {
    if let (SingularKind::Scalar(ScalarType::String), None) = (kind, facts) {
        return match form {
            DerForm::UTF8_STRING => Ok(Leaf::Utf8String),
            DerForm::NUMERIC_STRING => Ok(Leaf::NumericString),
            DerForm::PRINTABLE_STRING => Ok(Leaf::PrintableString),
            DerForm::IA5_STRING => Ok(Leaf::Ia5String),
            DerForm::VISIBLE_STRING => Ok(Leaf::VisibleString),
            form => Err(format!("a string field with the form {form:?}")),
        }
        .map(Value::Leaf);
    }
    match (stated_type(kind, facts)?, form) {
        (Some(leaf), form) if leaf.form() == form => Ok(Value::Leaf(leaf)),
        (Some(leaf), form) => Err(format!(
            "{leaf:?} goes with {:?}, not {form:?}",
            leaf.form()
        )),
        (None, DerForm::OCTET_STRING) => Ok(Value::Leaf(Leaf::OctetString)),
        (None, DerForm::INTEGER) => Ok(Value::Leaf(Leaf::WideInteger(None))),
        (None, DerForm::TELETEX_STRING) => Ok(Value::Leaf(Leaf::TeletexString)),
        (None, DerForm::UNIVERSAL_STRING) => Ok(Value::Leaf(Leaf::UniversalString)),
        (None, DerForm::BMP_STRING) => Ok(Value::Leaf(Leaf::BmpString)),
        (None, DerForm::ANY) => Ok(Value::Any),
        (None, DerForm::DER_FORM_UNSPECIFIED) if within == Form::Held => Ok(Value::Raw),
        (None, form) => Err(format!("a bytes field with the form {form:?}")),
    }
}

/// The type the proto type and the facts give, or `None` for plain bytes.
fn stated_type(kind: SingularKind, facts: Option<&Kind>) -> Result<Option<Leaf>, String> {
    use ScalarType::{
        Bool, Bytes, Fixed32, Fixed64, Int32, Int64, Sfixed32, Sfixed64, Sint32, Sint64, Uint32,
        Uint64,
    };
    let scalar = match kind {
        SingularKind::Scalar(scalar) => scalar,
        SingularKind::Enum(_) => return Err("an enum has no DER form".into()),
        SingularKind::Message(_) => return Err("a message is not a scalar".into()),
    };
    let int_meta = |s: ScalarType| -> Option<(bool, bool)> {
        match s {
            Uint32 | Fixed32 => Some((false, true)),
            Sint32 | Int32 | Sfixed32 => Some((true, true)),
            Uint64 | Fixed64 => Some((false, false)),
            Sint64 | Int64 | Sfixed64 => Some((true, false)),
            _ => None,
        }
    };
    match (scalar, facts) {
        (Bool, None) => Ok(Some(Leaf::Boolean)),
        (Bytes, None) => Ok(None),
        (Bytes, Some(Kind::BytesKind(kind))) => bytes_kind(*kind).map(Some),
        (Bytes, Some(Kind::Int(int))) => integer(scalar, int, None).map(Some),
        (s, Some(Kind::Int(int))) if int_meta(s).is_some() => {
            integer(scalar, int, int_meta(s)).map(Some)
        }
        (s, None) if int_meta(s).is_some() => {
            let (signed, narrow32) = int_meta(s).unwrap();
            let bits = if narrow32 { 32 } else { 64 };
            Ok(Some(Leaf::Integer {
                bits,
                signed,
                narrow32,
            }))
        }
        (_, None) => Err(format!("a {scalar:?} field has no DER form")),
        (_, Some(_)) => Err(format!("these facts give a {scalar:?} field no DER form")),
    }
}

fn bytes_kind(kind: EnumValue<BytesKind>) -> Result<Leaf, String> {
    match kind {
        EnumValue::Known(BytesKind::OBJECT_ID) => Ok(Leaf::ObjectId),
        EnumValue::Known(BytesKind::BIT_STRING) => Ok(Leaf::BitString),
        EnumValue::Known(BytesKind::TIME_UTC) => Ok(Leaf::UtcTime),
        EnumValue::Known(BytesKind::TIME_GENERALIZED) => Ok(Leaf::GeneralizedTime),
        EnumValue::Known(BytesKind::BYTES_KIND_UNSPECIFIED) => {
            Err("BYTES_KIND_UNSPECIFIED does not say what the bytes are".into())
        }
        EnumValue::Unknown(value) => Err(format!("unknown BytesKind value {value}")),
    }
}

fn integer(scalar: ScalarType, int: &Int, meta: Option<(bool, bool)>) -> Result<Leaf, String> {
    let (bits, signed) = (int.bits, int.signed);
    let bytes = scalar == ScalarType::Bytes;
    if int.c_long {
        return Err("c_long is a width of a C layout".into());
    }
    if let Some((is_signed, narrow32)) = meta {
        if signed != is_signed {
            return Err(
                "a signed integer is a sint32/sint64/int32/int64 and an unsigned one a uint32/uint64"
                    .into(),
            );
        }
        let max_bits = if narrow32 { 32 } else { 64 };
        return match bits {
            b if (1..=max_bits).contains(&b) => Ok(Leaf::Integer {
                bits: b,
                signed,
                narrow32,
            }),
            0 => Err("nothing states the integer's width".into()),
            _ => Err(format!("an integer of {bits} bits on a {scalar:?} field")),
        };
    }
    match bits {
        // Without a width the default of `signed` says nothing either.
        0 if bytes => Ok(Leaf::WideInteger(None)),
        65..=256 if bytes => Ok(Leaf::WideInteger(Some((bits, signed)))),
        _ => Err(format!("an integer of {bits} bits on a {scalar:?} field")),
    }
}
