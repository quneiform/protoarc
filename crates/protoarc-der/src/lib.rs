// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decodes strict DER into a protoarc tree node, and writes the node back as the same bytes.
//!
//! The value is described by a proto message whose fields carry ArcStar facts
//! ([`protoarc_arcstar::Facts`]), and its encoding by a [`protoarc_arcstar::Lowering`] with one
//! [`DerField`](protoarc_arcstar::DerField) for every field: its tagging and its form.
//!
//! # Schema
//!
//! | Field | Form | ASN.1 | In the tree |
//! |---|---|---|---|
//! | `bool` | `BOOLEAN` | BOOLEAN | the scalar |
//! | `uint64`, or `sint64` if signed, with `Int` of 1 to 64 bits | `INTEGER` | INTEGER | the scalar |
//! | `bytes`, with `Int` of 65 to 256 bits | `INTEGER` | INTEGER | `ceil(bits / 8)` octets |
//! | `bytes`, without a stated width | `INTEGER` | INTEGER | the content octets |
//! | `bytes` | `OCTET_STRING` | OCTET STRING | the content octets |
//! | `bytes` with `BytesKind` | unspecified | BIT STRING, OBJECT IDENTIFIER, UTCTime, GeneralizedTime | the content octets, for a BIT STRING with the count of unused bits |
//! | `string` | `UTF8_STRING`, `NUMERIC_STRING`, `PRINTABLE_STRING`, `IA5_STRING`, `VISIBLE_STRING` | the type of that name | the text |
//! | `bytes` | `TELETEX_STRING`, `UNIVERSAL_STRING`, `BMP_STRING` | the type of that name | the content octets, not converted |
//! | `bytes` | `ANY` | any one value | its tag, length and content |
//! | message | `SEQUENCE` | SEQUENCE, with the elements in the order the fields are declared | the message |
//! | message | `CHOICE` | CHOICE, of the arms of the message's one oneof | the message, with the arm |
//! | message with `Holds` | `OCTET_STRING` | OCTET STRING whose content is another value | the message, with the selected arm |
//! | repeated | `SEQUENCE_OF`, `SET_OF` | SEQUENCE OF, SET OF | the list |
//!
//! - A message whose only field is repeated can also have the form `CHOICE`: a type with one
//!   alternative, the list. It adds nothing to the bytes, and serves for a list of lists and for
//!   an OPTIONAL list, which proto cannot say otherwise.
//! - The last arm of a CHOICE can have the form `ANY`, without a tag of its own. It takes every tag
//!   that no other arm takes, and [`to_der`] refuses a value in it whose tag another arm takes. Such a
//!   CHOICE can start with any tag, so it cannot follow an OPTIONAL element, nor be an OPTIONAL
//!   element that is followed by another, nor an arm of a CHOICE with others, unless it has a tag.
//! - CHOICEs can be nested 64 deep without a tag between them, which is as deep as values can be.
//! - A message is a SEQUENCE where no field states its form: as the root and as a list entry. An
//!   entry for its field number 0, which no field has, states another one (`CHOICE`).
//! - Entries of a list have the type their proto type and facts give. A list of plain `bytes` has
//!   none, since OCTET STRING and ANY cannot be told apart, and neither has one of `string`.
//! - In a held message, an arm no case names takes the content of every other selecting value,
//!   uninterpreted. It is plain `bytes` with an unspecified form. Without such an arm those
//!   selecting values are refused.
//!
//! Anything else, and anything ambiguous or contradictory, is a [`DerError::Lowering`], whatever
//! the bytes are.
//!
//! # Integers above 64 bits
//!
//! An integer with a stated width of 65 to 256 bits is `ceil(bits / 8)` octets in the tree, most
//! significant first, in two's complement if signed. That is its canonical form, so a value has the
//! same root from DER, from a C layout, and from proto wire that carries this form. The wire schemes
//! do not check it: they accept a field with other octets, and it has another root.
//! - [`from_der`] widens the content, which is minimal, by repeating the sign.
//! - [`to_der`] refuses any other number of octets, and bits above the width that are not the sign, or
//!   not zero if the integer is unsigned. It writes the minimal content, with the zero octet that an
//!   unsigned integer needs before a top bit that is set.
//! - Zero is `ceil(bits / 8)` zero octets. Only empty bytes are a proto default, so it is in the node
//!   also if its field has no presence.
//! - A DEFAULT in the lowering is still content octets. A `Case.key` that such an integer selects is its
//!   value in the tree, and another length is an error of the lowering.
//!
//! An INTEGER without a stated width has no such form: it keeps its content octets.
//!
//! # Presence
//!
//! A value has the root it would have if it were decoded from canonical proto wire.
//! - In proto3 an element is OPTIONAL if its field is declared `optional`, and required otherwise.
//!   That goes for messages too, although proto gives them presence without the word.
//! - In proto2 and in editions an element is OPTIONAL if its field has explicit presence, and
//!   required if it is `required` or `LEGACY_REQUIRED`, or has none.
//! - A zero, `false`, empty string, empty bytes or empty list in a field without presence is not in
//!   the node. Its span is still there.
//! - An OPTIONAL element with a DEFAULT has the content octets of that default in its entry of the
//!   lowering. DER leaves the default out, so an element with that content is refused.
//!   Content that no value of the element's type has is an error of the lowering. For a value held
//!   in octets it is enough that one arm takes it, whichever the selecting value picks.
//!
//! # What is checked
//!
//! Tags and lengths are minimal and lengths definite; BOOLEAN is 0xFF or 0x00; INTEGER and OBJECT
//! IDENTIFIER are minimal; unused bits are zero; SET OF is in ascending order; times are in UTC
//! with seconds, no trailing zeros in a fraction, and midnight as hour 00. An integer has to fit
//! the width and sign the schema states.
//!
//! UTF8String is valid UTF-8, and the other types on `string` have only their characters.
//! UniversalString has four octets a character and BMPString two.
//!
//! Under ANY, the tag has to be one a DER value can have. Refused are the universal numbers 0, 15
//! and 37 and above, which no type has; a primitive EXTERNAL, EMBEDDED PDV, SEQUENCE, SET or
//! CHARACTER STRING; and a constructed encoding of every other universal type, among them the
//! string types, which BER allows. Tags of the other classes say nothing about their type and are
//! all accepted. Tag numbers are up to 32 bits.
//!
//! Not checked:
//! - that a time names a day and a time of day that exist;
//! - that the arcs of an object identifier are assigned, or its second arc within range;
//! - that a BIT STRING of named bits has no trailing zero bits: the schema does not say which
//!   bit strings have named bits;
//! - that the characters of a TeletexString, UniversalString or BMPString exist;
//! - the content of an ANY and of octets no case selects, which are kept as they are.
//!
//! # Encoding
//!
//! [`to_der`] is the inverse of [`from_der`]. What `from_der` accepts it writes back byte for byte,
//! and what it writes `from_der` decodes to the same root. Any other node is a
//! [`DerError::Node`] with the path of what is wrong: one with hidden or cold values, unknown
//! fields, content that `from_der` refuses, a default that the tree or DER leaves out, or a SET OF
//! out of order.
//!
//! [`DerScheme`] is also a [`protoarc_wire::EncodingScheme`]. It has no encoding of a
//! `DynamicMessage`.
//!
//! # Schemas and lowerings from someone else
//!
//! Check them with [`check_lowering_root`](protoarc_arcstar::check_lowering_root) before anything
//! here sees them. The root it compares with comes from the statement that is being checked, so
//! whoever stated it has chosen the schema and the lowering, and a sender in between has not.
//!
//! [`from_der`] and [`to_der`] look at the whole schema on every call. That takes memory in
//! proportion to its size, and the CHOICEs of a schema can take 2^20 tags from their arms, all
//! together. Time is not in proportion: every OPTIONAL element is compared with those that can
//! follow it, so a SEQUENCE with 18,000 of them in a row takes half a second. Limit the size of a
//! schema whose root nothing vouches for.
//!
//! # Memory
//!
//! No length in the input is trusted, so memory grows linearly with the input, but at a large
//! factor: every value has a span with its path, and a node or list entry. A 1 MB list of empty
//! lists takes about 240 MB. Limit the size of input that is not trusted before decoding it.
//!
//! [`to_der`] costs the size of what it writes, not the size of the node in memory: a node shares
//! its parts, and each is written wherever it is used. Memory is a small multiple of the octets
//! written, and each octet is copied once for every level it is nested in, up to 64. A few nodes
//! can reach the format's 4 GiB, so give [`to_der_within`] a limit for a node that is not trusted.

#![forbid(unsafe_code)]

mod content;
mod decode;
mod encode;
mod schema;
mod scheme;
mod tag;
mod view;

pub use decode::from_der;
pub use encode::{to_der, to_der_within};
pub use scheme::{DerError, DerScheme};
pub use view::view;
