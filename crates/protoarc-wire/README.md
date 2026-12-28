# protoarc-wire

Descriptor-guided binary Protocol Buffers, strict RFC 8259 ProtoJSON, Draft 2020-12 JSON Schema generation, direct `DynamicMessage` reflection, and one-pass ProtoArc v3 rooting built on Buffa.

## Core Capabilities

- **Binary wire and encoding schemes:** `from_wire`, `to_wire_with_scheme`, `ExactScheme`, `CanonicalScheme`, `CosmosAdr027Scheme`, `DeclaredScheme`, `ImplementationScheme`, schema-less `from_wire_raw` / `to_wire_raw`, and zero-tree-allocation `root_from_wire`.
- **Direct reflection (`reflect`):** Zero-wire-roundtrip conversion between hot `ProtoNode` / `ProtoArc` trees and `DynamicMessage` via `ProtoNodeReflectExt`, plus `active_oneof_field`.
- **Strict ProtoJSON and JSON-in-Proto (`json`):** Zero-dependency RFC 8259 typed ProtoJSON (`from_json`, `to_json`, `JsonScheme`) with standard well-known types (`Value`, `Struct`, `ListValue`, `Empty`, `Timestamp`, `Duration`, `FieldMask`, scalar wrappers, and `Any`), schemaless canonical `stdarc.json.Value` (`from_json_value_crep`, `to_json_value_crep`), and MultiRep JSON splicing (`from_json_multirep`, `to_json_multirep`).
- **JSON Schema and source comments (`json_schema`):** Draft 2020-12 JSON Schema generation with `$defs`/`$ref` cycle handling, optional inline mode, edition 2023 `required_fields`, recursive `ProjectionMask` disclosure filtering, and `.proto` comment extraction via `SourceComments`.
- **ProtoArc custom option extractors and generated schemas:** Extracts `protoarc.sieve` (50401), `protoarc.algebra` (50402, plus `ProductAlgebraEngine` and `expand_positive_region`), and `protoarc.derived_index` (50403), and exposes Buffa-generated `protoarc_wire::proto` types for `path.proto`, `mask_algebra.proto`, `derived_index.proto`, and `proof.proto` (including 0.9.2 `CutTransitionWitness`, `CutTransitionJournal`, `WitnessNode`, and `KeyedMapUpdateWitness`).

See [Protobuf Compatibility and Wire Interop](../../docs/protobuf-compatibility.md) and the [ProtoArc 0.9 Developer Guide](../../docs/protoarc-09-guide.md).
