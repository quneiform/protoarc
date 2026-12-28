// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A checked DER lowering.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use buffa::{EnumValue, ExtensionSet};
use buffa_descriptor::{DescriptorPool, FieldKind, MessageDescriptor, ScalarType, SingularKind};
use protoarc_arcstar::{
    Der, DerField, DerForm, How, Kind, Lowering, Refusal, StarPath, Tagging, field_facts,
};

/// Why bytes could not be decoded, or a node not encoded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DerError {
    /// The bytes are not the DER encoding of a value of the schema.
    #[error(transparent)]
    Refused(Refusal),
    /// The node is not one that DER bytes decode to.
    #[error("no DER for the node (path {:?}): {why}", .path.to_string())]
    Node {
        /// The value that is wrong or missing. It enters a held value with
        /// [`Step::Decoded`](protoarc_arcstar::Step::Decoded), as the path of a refusal does.
        path: StarPath,
        why: String,
    },
    /// The schema and the lowering do not state an encoding.
    #[error("no DER encoding: {0}")]
    Lowering(String),
}

/// A [`Lowering`] checked to state DER.
#[derive(Clone, Debug)]
pub struct DerScheme {
    /// By message full name and field number. Number 0 is the message itself.
    pub(crate) rules: HashMap<String, BTreeMap<u32, Rule>>,
}

/// How one field is tagged, and its form.
#[derive(Clone, Debug)]
pub(crate) struct Rule {
    pub tagging: Tagged,
    pub form: DerForm,
    /// Content octets of the DEFAULT.
    pub default: Option<Vec<u8>>,
}

/// Tagging with the number of its context-specific tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tagged {
    Universal,
    Implicit(u32),
    Explicit(u32),
}

impl DerScheme {
    /// Checks what can be checked without a schema. The lowering's `schema` digest is not
    /// compared with anything here.
    pub fn new(lowering: Lowering) -> Result<Self, DerError> {
        Self::checked(&lowering).map_err(DerError::Lowering)
    }

    /// Build a complete, explicit DER [`Lowering`] by inferring default ASN.1 forms for every
    /// field reachable from `desc` in `pool` and applying any caller-provided `overrides`
    /// (such as `PRINTABLE_STRING`, arbitrary-width `INTEGER` on `bytes`, `SET_OF`, `IMPLICIT` /
    /// `EXPLICIT` context tags, or ASN.1 `DEFAULT`s).
    ///
    /// Default mapping when no override is supplied for `(message, field_number)`:
    /// - `bool` -> `BOOLEAN`
    /// - `uint64` / `sint64` (or `bytes` with `Int` fact) -> `INTEGER`
    /// - `string` -> `UTF8_STRING`
    /// - `bytes` with `BytesKind` -> `DER_FORM_UNSPECIFIED` (type taken from `BytesKind`)
    /// - plain `bytes` -> `OCTET_STRING`
    /// - `repeated` -> `SEQUENCE_OF`
    /// - message with `Holds` -> `OCTET_STRING`
    /// - message with a single real `oneof` -> `CHOICE`, otherwise `SEQUENCE`
    pub fn lowering_with_defaults(
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        overrides: impl IntoIterator<Item = DerField>,
    ) -> Result<Lowering, DerError> {
        let mut by_key: BTreeMap<(String, u32), DerField> = BTreeMap::new();
        for ov in overrides {
            let key = (ov.message.clone(), ov.number);
            if by_key.insert(key.clone(), ov).is_some() {
                return Err(DerError::Lowering(format!(
                    "{} field {} is stated twice in overrides",
                    key.0, key.1
                )));
            }
        }

        let root_idx = pool
            .message_index(desc.full_name())
            .filter(|idx| std::ptr::eq(pool.message(*idx), desc))
            .ok_or_else(|| {
                DerError::Lowering(format!("{} is not from this pool", desc.full_name()))
            })?;

        let mut seen = HashSet::new();
        let mut queue = VecDeque::new();
        seen.insert(root_idx);
        queue.push_back(root_idx);

        while let Some(idx) = queue.pop_front() {
            let msg = pool.message(idx);
            let msg_name = msg.full_name().to_string();
            for field in msg.fields() {
                // Enqueue child messages regardless of override so their fields get defaults too.
                match field.kind() {
                    FieldKind::Singular(SingularKind::Message(child))
                    | FieldKind::List(SingularKind::Message(child))
                        if seen.insert(child) =>
                    {
                        queue.push_back(child);
                    }
                    _ => {}
                }

                let key = (msg_name.clone(), field.number());
                if by_key.contains_key(&key) {
                    continue;
                }
                let facts = field_facts(field).map_err(|e| DerError::Lowering(e.to_string()))?;
                let form = match field.kind() {
                    FieldKind::List(_) => DerForm::SEQUENCE_OF,
                    FieldKind::Singular(SingularKind::Message(child)) => {
                        if matches!(
                            facts.as_ref().and_then(|f| f.kind.as_ref()),
                            Some(Kind::Holds(_))
                        ) {
                            DerForm::OCTET_STRING
                        } else {
                            let child_desc = pool.message(child);
                            let real_oneofs = child_desc
                                .oneofs()
                                .iter()
                                .filter(|o| !o.is_synthetic())
                                .count();
                            if real_oneofs == 1
                                && child_desc.fields().iter().all(|f| {
                                    f.oneof_index().is_some_and(|oi| {
                                        !child_desc.oneofs()[usize::from(oi)].is_synthetic()
                                    })
                                })
                            {
                                DerForm::CHOICE
                            } else {
                                DerForm::SEQUENCE
                            }
                        }
                    }
                    FieldKind::Singular(SingularKind::Scalar(ScalarType::Bool)) => DerForm::BOOLEAN,
                    FieldKind::Singular(SingularKind::Scalar(
                        ScalarType::Uint32
                        | ScalarType::Sint32
                        | ScalarType::Int32
                        | ScalarType::Fixed32
                        | ScalarType::Sfixed32
                        | ScalarType::Uint64
                        | ScalarType::Sint64
                        | ScalarType::Int64
                        | ScalarType::Fixed64
                        | ScalarType::Sfixed64,
                    )) => DerForm::INTEGER,
                    FieldKind::Singular(SingularKind::Scalar(ScalarType::String)) => {
                        DerForm::UTF8_STRING
                    }
                    FieldKind::Singular(SingularKind::Scalar(ScalarType::Bytes)) => {
                        match facts.as_ref().and_then(|f| f.kind.as_ref()) {
                            Some(Kind::BytesKind(_)) => DerForm::DER_FORM_UNSPECIFIED,
                            Some(Kind::Int(_)) => DerForm::INTEGER,
                            _ => DerForm::OCTET_STRING,
                        }
                    }
                    _ => DerForm::DER_FORM_UNSPECIFIED,
                };
                by_key.insert(
                    key,
                    DerField {
                        message: msg_name.clone(),
                        number: field.number(),
                        form: form.into(),
                        ..Default::default()
                    },
                );
            }
        }

        Ok(Lowering {
            how: Some(How::Der(Box::new(Der {
                fields: by_key.into_values().collect(),
                ..Default::default()
            }))),
            ..Default::default()
        })
    }

    /// Convenience constructor that infers default ASN.1 forms for every reachable field in `desc`
    /// and merges any explicit `overrides` via [`Self::lowering_with_defaults`].
    pub fn from_defaults(
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        overrides: impl IntoIterator<Item = DerField>,
    ) -> Result<Self, DerError> {
        let lowering = Self::lowering_with_defaults(pool, desc, overrides)?;
        Self::new(lowering)
    }

    fn checked(lowering: &Lowering) -> Result<Self, String> {
        all_known("Lowering", lowering)?;
        let der = match &lowering.how {
            Some(How::Der(der)) => der,
            Some(How::Layout(_)) => return Err("the lowering is a layout, not DER".into()),
            None => return Err("the lowering states no encoding".into()),
        };
        all_known("Der", &**der)?;
        let mut rules: HashMap<String, BTreeMap<u32, Rule>> = HashMap::new();
        for field in &der.fields {
            let place = format!("{} field {}", field.message, field.number);
            let rule = rule(field).map_err(|why| format!("{place}: {why}"))?;
            let message = rules.entry(field.message.clone()).or_default();
            if message.insert(field.number, rule).is_some() {
                return Err(format!("{place} is stated twice"));
            }
        }
        Ok(Self { rules })
    }
}

fn all_known(name: &str, message: &impl ExtensionSet) -> Result<(), String> {
    match message.unknown_fields().iter().next() {
        Some(field) => Err(format!("unknown field {} in {name}", field.number)),
        None => Ok(()),
    }
}

fn rule(field: &DerField) -> Result<Rule, String> {
    all_known("DerField", field)?;
    // Every 32-bit number is a context-specific tag, so only a tag that goes unused is wrong.
    let tagging = match field.tagging {
        EnumValue::Known(Tagging::UNIVERSAL) if field.tag != 0 => {
            return Err(format!("tag {} is stated for a universal tag", field.tag));
        }
        EnumValue::Known(Tagging::UNIVERSAL) => Tagged::Universal,
        EnumValue::Known(Tagging::IMPLICIT) => Tagged::Implicit(field.tag),
        EnumValue::Known(Tagging::EXPLICIT) => Tagged::Explicit(field.tag),
        EnumValue::Unknown(value) => return Err(format!("unknown Tagging value {value}")),
    };
    let form = match field.form {
        EnumValue::Known(form) => form,
        EnumValue::Unknown(value) => return Err(format!("unknown DerForm value {value}")),
    };
    let untagged = matches!(form, DerForm::ANY | DerForm::CHOICE);
    if untagged && matches!(tagging, Tagged::Implicit(_)) {
        return Err(format!(
            "{form:?} has no tag for an implicit one to replace"
        ));
    }
    let whole = matches!(form, DerForm::SEQUENCE | DerForm::CHOICE);
    if field.number == 0 && !(whole && tagging == Tagged::Universal && field.default.is_none()) {
        return Err(
            "a message by itself is an untagged SEQUENCE or CHOICE without a default".into(),
        );
    }
    if untagged && field.default.is_some() {
        return Err(format!(
            "the content of a default does not say what {form:?} it is"
        ));
    }
    Ok(Rule {
        tagging,
        form,
        default: field.default.clone(),
    })
}
