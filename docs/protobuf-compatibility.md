# Protobuf Compatibility and Wire Interop

ProtoArc operates directly on standard Protocol Buffers schemas and wire bytes (proto2, proto3, and Edition 2023). You do not need to rewrite existing `.proto` definitions to adopt ProtoArc, and existing Protobuf libraries such as prost, buffa, protobuf-go, and protoc-generated runtimes interoperate over standard wire bytes.

Every row in the matrix below is exercised by the integration suite in [tests/protobuf_compatibility.rs](../tests/protobuf_compatibility.rs) and [tests/encoding_schemes.rs](../tests/encoding_schemes.rs).

## Compatibility Matrix

| Protobuf feature | ExactScheme (lossless) | CanonicalScheme (deterministic) | Notes |
|---|---|---|---|
| Proto2, proto3, Edition 2023 descriptors | Supported | Supported | Presence rules read from descriptor metadata, including proto3 synthetic oneofs and Edition 2023 explicit default presence. |
| Implicit presence scalars | Preserved as decoded | Default values omitted | Zero / false / empty values are absent in canonical trees unless the field has explicit presence. |
| Explicit presence scalars (proto2 optional, proto3 optional, Edition 2023 default) | Preserved, including default values | Preserved, including default values | Setting an explicit-presence field to 0 or empty string stays distinct from removing it. |
| Real `oneof` fields | Last wire occurrence wins; replacement clears prior arm | Last wire occurrence wins; replacement clears prior arm | `ProtoNode::to_dynamic` fails closed if a manually constructed node populates two arms of the same real oneof. |
| Ordered repeated fields (packed and unpacked) | Order preserved; non-consecutive wire tags merged | Order preserved; re-encoded canonically (packed where valid) | Supports element replacement, insertion, and deletion. Lists longer than 16 elements automatically promote to 4-ary Merkle list collections. |
| Map fields (`map<K, V>`) | Duplicate keys resolve last-wins | Sorted by canonical key order; duplicate keys resolve last-wins | Maps above the configured threshold promote to 16-way radix Merkle maps (`MapScheme::Radix16V1`). |
| Unknown fields (varint, fixed32, fixed64, length-delimited) | Preserved in wire order across read, edit, and re-encode | Rejected fail-closed (including nested messages and map entries) | Unknown fields are committed inside a node's structural hash in `ExactScheme` and carried on `ProofStep`. |
| Proto2 delimited groups (wire types 3 and 4) | Rejected | Rejected | Deprecated proto2 group syntax is unsupported. |
| Floating-point `-0.0` and NaN payloads | Exact IEEE-754 bits preserved | Exact IEEE-754 bits preserved | Both structural hashing and canonical proof wire encoding (`proof.proto`) preserve raw 32-bit and 64-bit float bit patterns. |
| UTF-8 validation on `string` fields | Enforced on decode | Enforced on decode | Invalid UTF-8 bytes are rejected for `string` fields while `bytes` fields accept arbitrary binary payloads. |
| Schema evolution across historical cuts | Supported | Supported (per descriptor version) | Historical cuts remain readable under their original schema; new fields written by v2 appear as preserved unknown fields when opened under v1 under `ExactScheme`. |

## Equality Semantics

ProtoArc separates wire-byte equality from structural equality:

- **Structural equality (`TreeHash`):** Two messages produce the same `TreeHash` whenever they decode to the same logical fields, values, and preserved unknown fields — regardless of wire field order, packed vs unpacked repeated encoding, map entry order on the wire, or non-minimal varints accepted by `ExactScheme`.
- **Wire equality (`ExactScheme` vs `CanonicalScheme`):** `ExactScheme` accepts valid non-canonical protobuf wire encodings (out-of-order fields, unpacked scalar lists, duplicate keys, unknown fields) and normalizes them into the canonical tree. Re-encoding with `CanonicalScheme` always yields one deterministic byte sequence for any accepted message.

## Interoperating with prost

ProtoArc has no runtime dependency on prost, and prost messages interoperate directly over standard Protobuf wire bytes.

If your application already generates Rust types with `prost-build`, compile the same `.proto` files to a `FileDescriptorSet` (using `prost_build::Config::file_descriptor_set_path` or `protoc --include_imports --descriptor_set_out=...`), load it once into a `DescriptorPool`, and bridge prost messages into ProtoArc in two lines:

```rust
use prost::Message as _;
use protoarc::prelude::*;

// 1. Encode any prost message into standard protobuf wire bytes and ingest into ProtoArc.
let wire_bytes: Vec<u8> = my_prost_msg.encode_to_vec();
let arc = ProtoArc::from_wire(pool, desc, &wire_bytes, RedactionMode::None)?;

// 2. Fork with copy-on-write sharing, prove fields, or dehydrate into a BlockStore.
let forked = arc.fork(&FieldDiff::new(vec![FieldEdit::set(
    FieldPath::fields(&[2]),
    FieldValue::Scalar(Scalar::Uint64(42)),
)]))?;

// 3. Re-encode back to standard protobuf wire bytes and decode into prost.
let out_bytes = forked.to_wire_with_scheme(&ExactScheme, pool, desc)?;
let updated_prost = MyProstMsg::decode(out_bytes.as_slice())?;
```

When you do not even need a descriptor (for example, forwarding opaque protobuf envelopes through a Merkle store), `ProtoArc::from_wire_raw` and `ProtoArc::to_wire_raw` work directly on raw protobuf wire bytes without a `DescriptorPool`.

## Direct Reflection Without Wire Round-Trips

When working with dynamic schemas (such as MCP tool payloads or generic runtime envelopes), `ProtoNodeReflectExt` (`protoarc::reflect`) converts directly between a hot `ProtoNode` and a `buffa_descriptor::DynamicMessage` without serializing and re-parsing intermediate wire bytes:

- `arc.to_dynamic(&schema)` populates nested messages, repeated fields, maps (including `MerkleMap`), real `oneof`s (enforcing exclusivity), and preserved unknown fields directly.
- `ProtoArc::from_dynamic(&dynamic_msg, RedactionMode::None)` builds a `ProtoArc` directly from a `DynamicMessage`.
- `active_oneof_field(desc, arc.root(), "payload")` inspects the active arm of a named `oneof` with zero allocations.

## Strict ProtoJSON, Well-Known Types, and JSON Schema

`protoarc-wire::json` and `protoarc-wire::json_schema` extend descriptor-guided compatibility to JSON without external JSON dependencies:

- **Typed ProtoJSON (`from_json`, `to_json`, `JsonScheme`):** Strict RFC 8259 parser and emitter matching `CanonicalScheme` binary wire tree hashes across camelCase and snake_case field names, 64-bit integer strings, enums, real oneofs, strict RFC 4648 base64 bytes, maps, and standard well-known types (`Value`, `Struct`, `ListValue`, `Empty`, `Timestamp`, `Duration`, `FieldMask`, scalar wrappers, and descriptor-pool `Any`). Non-canonical JSON syntax (duplicate keys, trailing commas, non-finite float strings other than `"NaN"`/`"Infinity"`/`"-Infinity"`, malformed integers) and cold or redacted nodes fail closed.
- **Schemaless JSON-in-Proto (`from_json_value_crep`, `to_json_value_crep`):** Canonicalizes arbitrary JSON documents into `stdarc.json.Value` with exact decimal canonicalization and sorted object keys so semantically equivalent JSON payloads produce one canonical tree hash and binary protobuf wire encoding.
- **Draft 2020-12 JSON Schema (`message_to_json_schema_with_fds`):** Generates JSON Schemas directly from compiled descriptors with `$defs`/`$ref` cycle handling (or optional inline expansion), explicit `required_fields` overrides for edition 2023 messages, recursive `ProjectionMask` disclosure filtering, and extracted `.proto` documentation comments via `SourceComments`.
