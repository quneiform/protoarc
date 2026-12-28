# protoarc-layout

C structure, page-table, and network-packet layout decoder, encoder, patcher, and layered dissector for ProtoArc trees (`protoarc::layout` behind the `layout` feature).

## What It Provides

- `from_layout`, `to_layout`, `patch_layout`, and `patch_field`: decodes C structures under target ABIs (with native 32-bit/64-bit scalar defaults and `Abi.ignore_padding`) or explicit bit offsets into one canonical ProtoArc tree hash across architectures, and patches modified fields back to native bytes without disturbing untouched padding.
- `LayoutScheme`: checked ABI and explicit-offset lowering schemes (`x86_64`, `be32`, `packed_le`, `network_be`) driving `from_layout`, `to_layout`, `patch_layout`, `patch_field`, and `dissect_layers`.
- `dissect_layers` and `PacketDissection::patch_field_by_filter`: Wireshark-style layered packet dissection and targeted header patching using `(arc.ws)` and `(arc.proto)` schema annotations.
- `protoarc_layout::view` function: traced-view integration over `InTree`, `ColdInTree`, `Pages`, and `Derived` for single-page Radix-16 guest-RAM and sub-packet `FieldByteRangeProof`s.

See the [ArcStar Specification](../../docs/arcstar-spec.md) and [examples/arcstar](../../examples/arcstar/README.md).
