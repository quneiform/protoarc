// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A checked DER lowering.

use std::collections::{BTreeMap, HashMap};

use buffa::{EnumValue, ExtensionSet};
use protoarc_arcstar::{DerField, DerForm, How, Lowering, Refusal, StarPath, Tagging};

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
