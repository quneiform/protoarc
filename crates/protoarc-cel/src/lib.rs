//! `protoarc-cel` — a CEL bridge over `buffa-descriptor` reflection pools and `cel-core`.
//!
//! - [`bridge::BuffaProtoRegistry`] resolves CEL types and builds messages from a
//!   `buffa_descriptor::DescriptorPool`, so `cel-core` can check and evaluate expressions over
//!   runtime-described messages.
//! - Conversions between `buffa_descriptor::Value`, `cel_core::Value` and `cel.expr.Value`.
//! - Conversions between `cel.expr.CheckedExpr` and `cel_core::Ast`, and evaluation of a
//!   checked expression with bound variables.
//! - [`arc_value::ProtoArcMessageValue`] for lazy CEL evaluation over immutable [`protoarc_tree::ProtoArc`]s.
//!
//! The `cel.expr` messages are generated from the protos under `proto/`, and
//! [`CEL_EXPR_FDS`] holds their `FileDescriptorSet` with every import included.

#![forbid(unsafe_code)]

pub mod arc_value;
pub mod bridge;
pub mod watch;

/// Generated `cel.expr` messages.
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/mod.rs"));
}

pub use proto::cel::expr;

/// The `cel-core` this crate is built against, so callers name the same types.
pub use cel_core;

pub use arc_value::{
    CelCacheStats, CelEvalCache, CelProgram, ProtoArcMessageValue, diff_protoarc_paths,
    protoarc_cel_env, protoarc_cel_extension,
};
pub use bridge::{
    BuffaFieldShape, BuffaMessageValue, BuffaProtoRegistry, ast_to_checked_expr,
    buffa_value_to_cel, buffa_value_with_kind_to_cel, cel_to_buffa_value, checked_expr_to_ast,
    decode_value_at_path, duration_to_dynamic, eval_checked_expr, eval_checked_expr_detailed,
    proto_value_to_buffa, timestamp_to_dynamic,
};
pub use watch::{CelWatchEvent, CelWatchSet};

use protoarc_wire::{AnyError, PathError};
use thiserror::Error;

/// Build-time compiled `FileDescriptorSet` for `cel.expr` (`syntax`, `checked`, `value`) and
/// the `google.protobuf` files they import, plus `google/protobuf/wrappers.proto`.
pub const CEL_EXPR_FDS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cel_expr.fds"));

/// Errors from the CEL bridge.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum CelError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("descriptor error: {0}")]
    Descriptor(String),
    #[error("wire decode error: {0}")]
    Decode(String),
    /// A field path did not resolve against the descriptor.
    #[error(transparent)]
    Path(#[from] PathError),
}

impl From<AnyError> for CelError {
    fn from(e: AnyError) -> Self {
        match e {
            AnyError::InvalidTypeUrl(msg) => Self::InvalidArgument(msg),
            AnyError::UnknownSchema(name) => Self::Unsupported(format!("unknown schema '{name}'")),
            other @ (AnyError::TypeMismatch { .. } | AnyError::Decode { .. }) => {
                Self::InvalidArgument(other.to_string())
            }
        }
    }
}
