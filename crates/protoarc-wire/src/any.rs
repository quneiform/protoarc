// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `google.protobuf.Any` packing for runtime (`DynamicMessage`) and generated messages.
//!
//! Type URLs use the canonical `type.googleapis.com/` prefix. Unpacking checks the prefix,
//! resolves the message by full name, and decodes the payload.

use std::sync::Arc;

use buffa::{Message, MessageName};
use buffa_descriptor::{DescriptorPool, DynamicMessage, ReflectMessage};
use buffa_types::google::protobuf::Any;
use thiserror::Error;

/// The type URL prefix written by every packer in this module.
pub const TYPE_URL_PREFIX: &str = "type.googleapis.com/";

/// Errors from packing and unpacking `google.protobuf.Any`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AnyError {
    /// The type URL is empty, lacks [`TYPE_URL_PREFIX`], or names no message.
    #[error("invalid type url: {0}")]
    InvalidTypeUrl(String),
    /// The type URL names a message the descriptor pool does not hold.
    #[error("unknown schema '{0}'")]
    UnknownSchema(String),
    /// The type URL names a different message from the one requested.
    #[error("expected '{expected}', got '{got}'")]
    TypeMismatch { expected: String, got: String },
    /// The payload does not decode as the named message.
    #[error("failed to decode '{full_name}': {message}")]
    Decode { full_name: String, message: String },
}

/// `type.googleapis.com/<full_name>`.
pub fn canonical_type_url(full_name: &str) -> String {
    format!("{TYPE_URL_PREFIX}{full_name}")
}

/// Return the message full name of a canonical type URL.
pub fn strip_type_url_prefix(type_url: &str) -> Result<&str, AnyError> {
    if type_url.is_empty() {
        return Err(AnyError::InvalidTypeUrl(
            "Any.type_url must be non-empty".to_string(),
        ));
    }
    let rest = type_url.strip_prefix(TYPE_URL_PREFIX).ok_or_else(|| {
        AnyError::InvalidTypeUrl(format!(
            "Any.type_url must start with '{TYPE_URL_PREFIX}', got '{type_url}'"
        ))
    })?;
    if rest.is_empty() {
        return Err(AnyError::InvalidTypeUrl(
            "Any.type_url is missing message full name".to_string(),
        ));
    }
    Ok(rest)
}

/// Pack a runtime message under its descriptor's full name.
pub fn pack_dynamic_any(msg: &DynamicMessage) -> Any {
    Any {
        type_url: canonical_type_url(msg.message_descriptor().full_name()),
        value: msg.encode_to_vec().into(),
        ..Default::default()
    }
}

/// Unpack into a runtime message, resolving the type URL against `pool`.
pub fn unpack_dynamic_any(
    any: &Any,
    pool: &Arc<DescriptorPool>,
) -> Result<DynamicMessage, AnyError> {
    let full_name = strip_type_url_prefix(&any.type_url)?;
    let msg_idx = pool
        .message_index(full_name)
        .ok_or_else(|| AnyError::UnknownSchema(full_name.to_string()))?;
    DynamicMessage::decode(Arc::clone(pool), msg_idx, any.value.as_ref()).map_err(|e| {
        AnyError::Decode {
            full_name: full_name.to_string(),
            message: e.to_string(),
        }
    })
}

/// Pack a generated message under its `MessageName::TYPE_URL`.
pub fn pack_message_any<M: Message + MessageName>(msg: &M) -> Any {
    Any {
        type_url: M::TYPE_URL.to_string(),
        value: msg.encode_to_vec().into(),
        ..Default::default()
    }
}

/// Unpack into the generated message `M`, refusing a type URL that names another message.
pub fn unpack_message_any<M: Message + MessageName + Default>(any: &Any) -> Result<M, AnyError> {
    let full_name = strip_type_url_prefix(&any.type_url)?;
    if full_name != M::FULL_NAME {
        return Err(AnyError::TypeMismatch {
            expected: M::FULL_NAME.to_string(),
            got: full_name.to_string(),
        });
    }
    M::decode_from_slice(&any.value).map_err(|e| AnyError::Decode {
        full_name: M::FULL_NAME.to_string(),
        message: e.to_string(),
    })
}
