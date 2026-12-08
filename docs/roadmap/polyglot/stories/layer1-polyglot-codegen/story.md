---
kind: story
work_item: codegen
id: layer1-polyglot-codegen
name: "Polyglot Zig, C++, and TypeScript emitters in protoarc-build"
consumer: binding-author
acceptance: [E1.A1, E1.A2]
invest:
  independent: "Depends on protoarc-build's existing FileDescriptorSet helpers (pub(crate) MsgEntry, MapEntrySpec, field_has_explicit_presence, and field_is_required_scalar in crates/protoarc-build/src/lib.rs, plus struct EnumInfo at projected.rs:100 promoted from private to pub(crate)) and protoarc-c ABI v3 symbols from c-slab-abi (protoarc_view_read_bytes_into, BLAKE3/PARC3)."
  negotiable: "Exact method naming on Config (TargetLang enum vs generate_{zig,cpp,ts}_to_string) and generated TypeScript declaration style (d.ts + ESM wrapper) pending ts-ffi-spike."
  valuable: "Binding authors generate typed, zero-copy Zig, C++, and TypeScript view/draft wrappers with compile-time ProtoarcPathStep constants and PROTOARC_ERR_NOT_CONTIGUOUS multi-leaf fallback directly from FileDescriptorSet without hand-writing field paths."
  estimable: "One landing inside crates/protoarc-build/** (~900-1,400 LOC across target emitters and golden/round-trip tests), assuming protoarc-c ABI v3 header symbols are settled."
  testable: "Golden snapshot tests and compilation/round-trip checks on fixtures/mcp_v1.proto and fixtures/acp_v1.proto verify generated Zig, C++, and TypeScript code matches Rust NodeView field values, multi-leaf bytes, and TreeHash."
competes_with: ""
retroactive: false
---

# Polyglot · `protoarc-build` Zig / C++ / TypeScript Emitters · Story

The consumer and the INVEST draft (except Small) are in frontmatter; Small is answered in each effort. See [the methodology README](../../../README.md) and [the polyglot roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | Given a compiled `FileDescriptorSet` for `mcp_v1.proto` and `acp_v1.proto`, `protoarc-build::Config` preserves existing Rust `NodeView` / projected-view outputs unchanged while emitting deterministic `.zig`, `.hpp`, and `.ts` typed view/draft modules with compile-time `ProtoarcPathStep` constants for scalars, enums, nested messages, maps, and repeated fields. |
| E1.A2 | Given a `ProtoArc` tree containing both inline/single-leaf strings/bytes and multi-leaf chunked bytes triggering `PROTOARC_ERR_NOT_CONTIGUOUS`, generated Zig, C++, and TypeScript view accessors take the zero-copy `ProtoarcSlice` fast path when contiguous and fall back cleanly to `protoarc_view_read_bytes_into`, matching Rust `NodeView` field values and `TreeHash`. |

## Efforts

- [E1.0.1-zig-cpp-ts-codegen](efforts/E1.0.1-zig-cpp-ts-codegen/effort.md)
