# ArcStar specification

## 1. Crates

1. **`protoarc-arcstar`** (`crates/protoarc-arcstar`, depends on `protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `buffa`, `buffa-descriptor`; generates `protoarc.arcstar.v0` from `proto/protoarc/arcstar.proto` and `arcstar_lowering.proto`):
   - Options that a schema imports: `facts` (50871) on fields, `bit_unit` (50872) on messages. `Lowering`, which no schema imports: how one schema appears as bytes, as DER or as a C structure layout.
   - `schema_root`, `lowering_root` and `check_lowering_root` (§3), and `verify_range` for a byte range inside a bytes chunk tree.
   - What decoders share: `Decoded`, `Span`, `StarPath`, `Refusal`, `ByteSource`.
2. **`protoarc-der`** (`crates/protoarc-der`, depends on `protoarc-arcstar`, `protoarc-tree`, `protoarc-wire`, `der`):
   - `from_der` and `to_der`: strict DER to a `ProtoNode` and back to the same bytes, under a schema and a DER lowering. `DerScheme` implements `EncodingScheme` (§2).
3. **`protoarc-layout`** (`crates/protoarc-layout`, depends on `protoarc-arcstar`, `protoarc-tree`):
   - `from_layout`: the bytes of a C structure to a `ProtoNode`, under an ABI or stated offsets. The same values give the same root on every target.

## 2. Encoding scheme

- **`DerScheme` (`protoarc.encoding.Der` `0.1.0`, in `protoarc-der`)**: Strict DER under one ArcStar lowering. `encode_node` writes a node back as the bytes it came from; `encode`, from a `DynamicMessage`, is `SchemeError::Unsupported`. The name and version do not say which lowering: a root of a value decoded from DER is recorded with the version and the lowering root.

## 3. The root of a schema and its lowering

`lowering_root` is the structure root of a `protoarc.arcstar.v0.Lowering`, whose field 1 holds the `schema_root`: the structure root of the `google.protobuf.FileDescriptorSet` with the schema. Every parameter is fixed, and a change to any of them gives other roots:

| Parameter | Value |
|---|---|
| Hash algorithm | SHA-256 |
| Chunk configuration | inline up to 256 bytes, then chunks of 4096 bytes, arity 4 |
| Redaction mode | `NONE` |
| Decode mode | `Exact`, over the message in normal form |
| Descriptors | the `descriptor.proto`, `arcstar.proto` and `arcstar_lowering.proto` that `protoarc-arcstar` is built with, with the options 50871 and 50872 as ordinary fields of `FieldOptions` and `MessageOptions` |

Normal form: files in ascending order of name, without `source_code_info`; the entries of a lowering in ascending order of message name and field number; the `facts` records of one field merged. What the root cannot cover is refused, among it every custom option but these two. The module `protoarc_arcstar::root` has the whole definition.
