// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc-wire` — Descriptor-guided binary Protocol Buffers, strict RFC 8259 ProtoJSON,
//! Draft 2020-12 JSON Schema generation, direct `DynamicMessage` reflection, one-pass raw-bytes
//! v3 rooting, `buffa` `MessageView` extensions, descriptor-guided field paths, ProtoArc custom
//! option extractors (`50401`–`50403`), and `google.protobuf.Any` helpers.

#![forbid(unsafe_code)]

pub mod any;
pub mod buffa_backend;
pub mod compiled_schema;
pub mod derived_index;
pub mod descriptor_path;
pub mod json;
pub mod json_schema;
pub mod lazy;
pub mod mask;
pub mod mask_algebra;
pub mod reflect;
pub mod scheme;
pub mod sieve;
pub mod wire;

/// ProtoArc's own edition 2023 messages generated from `proto/protoarc/{path,mask_algebra,derived_index,proof}.proto`:
/// `FieldPath`, `FieldPathElement`, `ByteRange`, `Wildcard`, `IndexRange`, `Mask`, `RedactionMode`,
/// `FieldSieveOptions`, `FieldAlgebraOptions`, `CommittedMaskTree`, `DerivedIndexOptions`, and
/// canonical proof wire types.
pub mod proto {
    #![allow(clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/mod.rs"));
    pub use self::protoarc::*;
}

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use protoarc_tree::{ProtoArc, RedactionMode, WireCodec};

pub use buffa_backend::{BuffaBackendError, BuffaTree, ProtoSchema};
pub use compiled_schema::{
    CompiledField, CompiledFieldKind, CompiledMapKeyKind, CompiledMessage, CompiledSchema,
    CompiledSchemaRegistry, CompiledValueKind, from_wire_compiled, from_wire_compiled_observed,
    to_wire_compiled, to_wire_compiled_declared,
};
pub use derived_index::{DERIVED_INDEX_FIELD_OPTION_TAG, extract_derived_index_specs};
pub use descriptor_path::ByteRange;
pub use lazy::LazyProtoArc;
pub use mask::{
    ProjectedBundle, field_kinds, mask_from_named_paths, mask_from_proto, project_arc_for_paths,
    project_arc_for_paths_hydrating, project_root_for_paths,
};
pub use mask_algebra::{
    ALGEBRA_FIELD_OPTION_TAG, AlgebraClass, BinaryCombinerFn, BuiltinFieldAlgebra,
    CustomAlgebraRegistry, ExpandedRegion, FieldAlgebraRule, LawVerificationReceipt, LawViolation,
    MaskAlgebraError, ProductAlgebraEngine, ProductAlgebraPlan, RegisteredCustomAlgebra,
    UnaryNegateFn, expand_positive_region, extract_field_algebra_options,
    extract_message_algebra_plan, fold_canonical, verify_algebra_laws,
};

pub use any::{
    AnyError, TYPE_URL_PREFIX, canonical_type_url, pack_dynamic_any, pack_message_any,
    strip_type_url_prefix, unpack_dynamic_any, unpack_message_any,
};
pub use descriptor_path::{
    CanonicalFieldPath, CanonicalMapKey, CanonicalStep, CanonicalSubscript, OverlapKind,
    PathElement, PathError, SchemaDigestIndex, SharedSchemaDigestMap, format_named_field_path,
    parse_field_path, parse_named_field_path,
};
pub use json::{
    JsonDecodeOptions, JsonEmitStats, JsonEncodeOptions, JsonError, JsonReuseMode, JsonScheme,
    JsonValue, MAX_JSON_DEPTH, canonicalize_json_number, decode_base64, encode_base64_into,
    encode_json_value, from_json, from_json_multirep, from_json_node, from_json_value_crep,
    from_json_value_multirep, json_crep_field, json_crep_number_path, json_crep_object_path,
    json_crep_string_path, json_object_member_span, parse_json_value, schema_fingerprint, to_json,
    to_json_multirep, to_json_value_crep, to_json_value_multirep, to_json_with_options,
    write_json_string, write_json_value,
};
pub use json_schema::{
    JsonSchemaOptions, SourceComments, message_to_json_schema, message_to_json_schema_string,
    message_to_json_schema_string_with_fds, message_to_json_schema_with_comments,
    message_to_json_schema_with_fds,
};
pub use reflect::{
    ProtoNodeReflectExt, active_oneof_field, dynamic_to_proto_arc, dynamic_to_proto_node,
    proto_arc_to_dynamic, proto_node_to_dynamic,
};
pub use scheme::{
    CanonicalScheme, CosmosAdr027Scheme, DeclaredScheme, EncodingScheme, ExactScheme,
    ImplementationScheme, PackageSemVer, PackageVersionRange, SchemeError,
};
pub use sieve::{SIEVE_FIELD_OPTION_TAG, extract_use_class_sieve};
pub use wire::{
    WireError, from_wire, from_wire_raw, from_wire_with_scheme, root_from_wire,
    root_from_wire_with, root_from_wire_with_scheme, roots_from_wire, to_wire_raw,
    to_wire_with_scheme,
};

/// Extension methods adding `buffa` descriptor-guided wire decode/encode onto [`ProtoArc`].
pub trait ProtoArcWireExt: Sized {
    fn from_wire(
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
        mode: RedactionMode,
    ) -> Result<Self, WireError>;

    fn from_wire_with_scheme(
        scheme: &dyn EncodingScheme,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
        mode: RedactionMode,
    ) -> Result<Self, WireError>;

    fn to_wire_with_scheme(
        &self,
        scheme: &dyn EncodingScheme,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
    ) -> Result<Vec<u8>, WireError>;

    fn from_wire_raw(bytes: &[u8], mode: RedactionMode) -> Result<Self, WireError>;

    fn to_wire_raw(&self) -> Result<Vec<u8>, WireError>;
}

impl ProtoArcWireExt for ProtoArc {
    fn from_wire(
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
        mode: RedactionMode,
    ) -> Result<Self, WireError> {
        from_wire(pool, desc, bytes, mode)
    }

    fn from_wire_with_scheme(
        scheme: &dyn EncodingScheme,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
        mode: RedactionMode,
    ) -> Result<Self, WireError> {
        from_wire_with_scheme(scheme, pool, desc, bytes, mode)
    }

    fn to_wire_with_scheme(
        &self,
        scheme: &dyn EncodingScheme,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
    ) -> Result<Vec<u8>, WireError> {
        to_wire_with_scheme(scheme, pool, desc, self)
    }

    fn from_wire_raw(bytes: &[u8], mode: RedactionMode) -> Result<Self, WireError> {
        from_wire_raw(bytes, mode)
    }

    fn to_wire_raw(&self) -> Result<Vec<u8>, WireError> {
        to_wire_raw(self)
    }
}

/// The schema-only codec decodes into a mode `NONE` arc, the profile the schema-only
/// `BuffaTree` codec hashes with; use [`from_wire`] with a mode for another.
impl WireCodec<ProtoSchema> for ProtoArc {
    type Error = WireError;

    fn decode_wire(schema: &ProtoSchema, bytes: &[u8]) -> Result<Self, Self::Error> {
        from_wire(
            schema.pool(),
            schema.descriptor(),
            bytes,
            RedactionMode::None,
        )
    }

    fn encode_wire(&self, schema: &ProtoSchema) -> Result<Vec<u8>, Self::Error> {
        to_wire_with_scheme(&ExactScheme, schema.pool(), schema.descriptor(), self)
    }
}

/// The schema-only codec decodes into a mode `NONE` arc, matching [`ProtoSchema`]; use
/// [`from_wire_compiled`] with a mode for `PLAIN_HASH`.
impl WireCodec<CompiledSchema> for ProtoArc {
    type Error = WireError;

    fn decode_wire(schema: &CompiledSchema, bytes: &[u8]) -> Result<Self, Self::Error> {
        from_wire_compiled(schema, bytes, RedactionMode::None)
    }

    fn encode_wire(&self, schema: &CompiledSchema) -> Result<Vec<u8>, Self::Error> {
        to_wire_compiled(schema, self)
    }
}

/// Extension trait adding zero-copy `buffa::MessageView` decoding onto [`protoarc_tree::FrozenLeaf`].
#[cfg(feature = "mmap")]
pub trait FrozenLeafExt {
    fn as_buffa_view<'a, M: buffa::MessageView<'a>>(&'a self) -> Result<M, buffa::DecodeError>;
}

#[cfg(feature = "mmap")]
impl FrozenLeafExt for protoarc_tree::FrozenLeaf {
    fn as_buffa_view<'a, M: buffa::MessageView<'a>>(&'a self) -> Result<M, buffa::DecodeError> {
        M::decode_view(self.as_bytes())
    }
}
