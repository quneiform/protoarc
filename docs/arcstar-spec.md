# ArcStar Specification

ArcStar extends ProtoArc with descriptor-driven commitments, decoding, patching, and selective disclosure over non-protobuf binary formats (ASN.1 DER, C memory structures, page tables, and layered network packets) using the same `ProtoNode`, `FieldPath`, `RegionMask`, and `FieldByteRangeProof` machinery.

## 1. Crates

1. **protoarc-arcstar** (`crates/protoarc-arcstar`, depends on protoarc-rule, protoarc-tree, protoarc-wire, buffa, and buffa-descriptor; generates `protoarc.arcstar.v0` and `arc` from `proto/protoarc/{arcstar,arcstar_lowering,arcstar_dissect,arc}.proto`):
   - Schema options: `facts` (50871) on fields, `bit_unit` (50872) on messages, Wireshark-style dissection metadata (`display` 50873 and `protocol` 50874 in `proto/protoarc/arcstar_dissect.proto`), and concise `arc.*` field/message shorthands (extensions 50880–50891 and 50894–50896 in `proto/protoarc/arc.proto`).
   - `Lowering` descriptors describing how a schema appears on the wire as ASN.1 DER or as a C/packet memory layout.
   - `schema_root`, `lowering_root`, and `check_lowering_root` (§3), `verify_range`, and lossless bidirectional conversion between `RangeProof` and no-std `protoarc_rule::ByteRangeProof`.
   - Shared decoder types: `Decoded`, `Span`, `StarPath`, `Refusal`, and `ByteSource`.
2. **protoarc-der** (`crates/protoarc-der`, depends on protoarc-arcstar, protoarc-tree, protoarc-view, protoarc-wire, and der):
   - `from_der`, `to_der`, `DerScheme` (including `DerScheme::from_defaults`), and the `protoarc_der::view` function: strict ASN.1 DER decoding, canonical re-encoding, and traced sub-value byte-range proofs over `InTree`, `ColdInTree`, `Pages`, and `Derived`.
3. **protoarc-layout** (`crates/protoarc-layout`, depends on protoarc-arcstar, protoarc-tree, and protoarc-view):
   - `from_layout`, `to_layout`, `patch_layout`, `patch_field`, `LayoutScheme`, the `protoarc_layout::view` function, and `dissect_layers` / `PacketDissection::patch_field_by_filter`: decodes, encodes, patches, and dissects C structures, guest memory pages, and layered network frames under target ABIs (with native 32-bit/64-bit scalar defaults and `Abi.ignore_padding`) or explicit bit offsets. The same field values produce the same canonical tree root on every target.
4. **protoarc-stdarc** (`crates/protoarc-stdarc` and `stdarc/`):
   - Compiled descriptors and helpers for reusable standard schemas: network headers (Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, TLS, UDP, DNS), POSIX/ELF64 C FFI structs, X.509 DER building blocks, and canonical JSON-in-Proto (`stdarc.json.Value`). See [stdarc/README.md](../stdarc/README.md).

## 2. Encoding and Lowering Schemes

- **DerScheme (`protoarc.encoding.Der` 0.1.0, in protoarc-der):** Implements `EncodingScheme` for strict ASN.1 DER under one ArcStar lowering (or built directly from schema annotations via `DerScheme::from_defaults`). `encode_node` writes a node back as the canonical DER bytes it came from; `encode` from a `DynamicMessage` returns `SchemeError::Unsupported`. Because the scheme name and version do not identify which lowering was used, a value root decoded from DER is paired with both the scheme version and its `lowering_root`.
- **LayoutScheme (in protoarc-layout):** Checked ABI or explicit bit-offset lowering scheme driving `from_layout`, `to_layout`, `patch_layout`, `patch_field`, and `dissect_layers` (with preconfigured schemes `x86_64`, `be32`, `packed_le`, and `network_be`), preserving untouched padding and sibling bytes across targeted field patches.

## 3. The Root of a Schema and Its Lowering

`lowering_root` is the canonical structure root of a `protoarc.arcstar.v0.Lowering`, whose field 1 holds the `schema_root`: the structure root of the `google.protobuf.FileDescriptorSet` defining the schema. Every commitment parameter is fixed so roots are deterministic across builds:

| Parameter | Value |
|---|---|
| Hash algorithm | SHA-256 |
| Chunk configuration | Inline up to 256 bytes, then chunks of 4,096 bytes, arity 4 |
| Redaction mode | `NONE` |
| Decode mode | `Exact`, over the message in normal form |
| Descriptor pool | `descriptor.proto` plus the built-in schemas compiled into protoarc-arcstar (`arcstar.proto` 50871–50872, `arcstar_lowering.proto`, `arcstar_dissect.proto` 50873–50874, `arc.proto` 50880–50891 and 50894–50896, `path.proto` 50401, `mask_algebra.proto` 50402, and `derived_index.proto` 50403) |

Normal form sorts files in ascending order of name, strips `source_code_info`, sorts lowering entries in ascending order of message name and field number, and merges repeated `facts` records on a field. Schemas combining standard ProtoArc options (50401–50403) with ArcStar options are accepted without changing the roots of schemas that omit them; any unrecognized custom option that the built-in descriptor pool cannot cover is refused fail-closed. See `protoarc_arcstar::root` for the complete implementation.
