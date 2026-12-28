# protoarc-codegen

Descriptor-driven Rust code generator and `build.rs` helper for ProtoArc over Buffa-generated Protobuf types. Zero proc-macros, zero `prost`, and zero runtime reflection in generated code.

## Generated Profiles

Given a compiled `FileDescriptorSet` (proto2, proto3, or Edition 2023), protoarc-codegen emits specialized wrappers across three materialization profiles:

- **Flat (PFD1):** Typed edits, `apply_recording`, `diff`, `apply_delta`, and delta projection.
- **Persistent (COW):** Immutable structurally shared wrappers over unchanged sub-messages and promoted maps without cryptographic hashing.
- **Merkle (PARC3 v2):** Structurally shared Radix-16 Merkle wrappers preserving unchanged sub-messages, maps, byte buffers, and cached 4 KiB leaf digests across mutations, with zero-wire `from_arc`, typed editors (`edit_sub_*`, `edit_map_*`, `edit_vec_*`), `apply_patch_tree`, `select_arc`, `region_hash`, and `witness_byte_range_overwrite`.

## Build-Script Helper (build feature)

Enable the optional `build` feature to invoke vendored `protoc`, buffa-build, built-in `protoarc/*.proto` includes, descriptor sets (with optional `include_source_info(true)`), and wrapper generation in one builder call:

```rust
protoarc_codegen::Build::new()
    .includes(["proto"])
    .protos(["my_schema.proto"])
    .descriptor_set_name("my_schema.fds")
    .include_source_info(true)
    .compile_descriptor_set()?;
```

Use `.compile_all()?` (or `.compile_flat()?` / `.compile_buffa_only()?`) to also generate Buffa types and ProtoArc wrappers alongside the descriptor set.

See [examples/arcstar](../../examples/arcstar/README.md), [examples/mcp-server](../../examples/mcp-server/README.md), and [examples/padb](../../examples/padb/README.md) for working `build.rs` setups.
