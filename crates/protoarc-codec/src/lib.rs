//! `protoarc-codec` — Zero-`serde` streaming document codecs, zero-copy string/fragment
//! sharing, and schema adapters for [`ProtoArc`](protoarc_tree::ProtoArc).
//!
//! # Capabilities
//! 1. **Zero-copy sharing:** [`SharedUtf8`] (validated UTF-8 [`Bytes`] slice) and
//!    [`FragmentCache`] (`(TreeHash, CodecId) -> Bytes`) so N concurrent readers of the
//!    same immutable `ProtoArc` subtree share the exact same encoded `Bytes` buffer.
//! 2. **Strongly-typed `JSON ↔ ProtoArc` ([`typed_json`]):** Descriptor-guided streaming
//!    transcoding directly between UTF-8 JSON bytes and [`ProtoArc`] with zero `serde`
//!    and zero intermediate `DynamicMessage` or `Value` DOM allocations.
//! 3. **Schemaless / dynamic `JSON ↔ ProtoArc` ([`dynamic_json`]):** Ingests arbitrary
//!    JSON into a canonical `google.protobuf.Value`/`Struct`/`ListValue` [`ProtoArc`]
//!    with deterministic [`TreeHash`](protoarc_tree::TreeHash) and CoW sharing.
//! 4. **Schema adapters ([`json_schema`]):** Converts JSON Schema (e.g. MCP tool
//!    `inputSchema` or OpenAPI object schemas) into a deterministic
//!    `FileDescriptorProto` / `DescriptorPool` **and** emits clean `.proto` source text.

#![forbid(unsafe_code)]

pub mod dynamic_json;
pub mod git_diff;
pub mod grep_result;
pub mod json_scanner;
pub mod json_schema;
pub mod pytest_report;
pub mod typed_json;

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Deref;
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use protoarc_tree::TreeHash;
use thiserror::Error;

pub use dynamic_json::{
    dynamic_protoarc_to_json, dynamic_protoarc_to_json_cached, json_to_dynamic_protoarc,
};
pub use git_diff::{
    GIT_DIFF_SCHEMA, git_diff_descriptor_pool, git_diff_from_repo, unified_diff_to_protoarc,
};
pub use grep_result::{
    GREP_RESULT_SCHEMA, git_grep_from_repo, grep_output_to_protoarc, grep_result_descriptor_pool,
};
pub use json_schema::{
    file_descriptor_to_proto_text, json_schema_to_descriptor_pool, json_schema_to_file_descriptor,
};
pub use pytest_report::{
    PYTEST_REPORT_SCHEMA, pytest_output_to_protoarc, pytest_report_descriptor_pool,
};
pub use typed_json::{
    json_to_protoarc, protoarc_to_json, protoarc_to_json_cached, protoarc_to_json_projected,
};

/// Default maximum JSON nesting depth.
pub const DEFAULT_MAX_DEPTH: usize = 64;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("invalid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("JSON syntax error at byte {offset}: {message}")]
    JsonSyntax { offset: usize, message: String },
    #[error("nesting depth exceeded limit ({limit})")]
    MaxDepthExceeded { limit: usize },
    #[error("type mismatch for field '{field}': {message}")]
    TypeMismatch { field: String, message: String },
    #[error("unsupported construct: {0}")]
    Unsupported(String),
    #[error("schema error: {0}")]
    Schema(String),
}

/// Wire / text encoding identifier for [`FragmentCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CodecId {
    Json,
    ProtoWire,
}

/// Immutable, reference-counted UTF-8 string backed by [`Bytes`].
///
/// Cloning is an `O(1)` atomic refcount bump; slicing a sub-range borrows the
/// exact same backing buffer with zero `String` allocation.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedUtf8(Bytes);

impl SharedUtf8 {
    pub const fn from_static(s: &'static str) -> Self {
        Self(Bytes::from_static(s.as_bytes()))
    }

    pub fn from_utf8_bytes(bytes: Bytes) -> Result<Self, std::str::Utf8Error> {
        std::str::from_utf8(&bytes)?;
        Ok(Self(bytes))
    }

    pub fn slice(&self, range: std::ops::Range<usize>) -> Self {
        let s = self.as_str();
        assert!(s.is_char_boundary(range.start) && s.is_char_boundary(range.end));
        Self(self.0.slice(range))
    }

    pub fn slice_ref(&self, sub: &str) -> Self {
        Self(self.0.slice_ref(sub.as_bytes()))
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("SharedUtf8 invariant: valid UTF-8")
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Bytes {
        self.0
    }
}

impl Deref for SharedUtf8 {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for SharedUtf8 {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<&'static str> for SharedUtf8 {
    fn from(s: &'static str) -> Self {
        Self::from_static(s)
    }
}

impl From<String> for SharedUtf8 {
    fn from(s: String) -> Self {
        Self(Bytes::from(s.into_bytes()))
    }
}

impl fmt::Debug for SharedUtf8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for SharedUtf8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Content-addressed encoded-fragment cache keyed by `(TreeHash, CodecId)`.
///
/// When N concurrent readers (e.g. multiple RPC transports or agents) read the
/// same immutable `ProtoArc` subtree, the encoded `Bytes` buffer is produced
/// once and shared via `O(1)` `Bytes::clone()` (identical backing pointer).
#[derive(Clone)]
pub struct FragmentCache {
    inner: Arc<RwLock<BTreeMap<(TreeHash, CodecId), Bytes>>>,
    max_entries: usize,
}

impl Default for FragmentCache {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl FragmentCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(BTreeMap::new())),
            max_entries: max_entries.max(1),
        }
    }

    pub fn get_or_encode(
        &self,
        hash: TreeHash,
        codec: CodecId,
        encode: impl FnOnce() -> Result<Bytes, CodecError>,
    ) -> Result<Bytes, CodecError> {
        if let Ok(guard) = self.inner.read()
            && let Some(hit) = guard.get(&(hash, codec))
        {
            return Ok(hit.clone());
        }
        let encoded = encode()?;
        if let Ok(mut guard) = self.inner.write() {
            if guard.len() >= self.max_entries
                && let Some(first_key) = guard.keys().next().copied()
            {
                guard.remove(&first_key);
            }
            guard.insert((hash, codec), encoded.clone());
        }
        Ok(encoded)
    }

    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
