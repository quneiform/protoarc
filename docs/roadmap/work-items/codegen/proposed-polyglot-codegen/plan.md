---
kind: plan
work_item: codegen
status: draft
tasks:
  - id: E1.0.1-zig-cpp-ts-codegen
    depends_on: []
    gate: "c-abi/c-slab-abi"
    write_scope: ["crates/protoarc-build/**"]
competes_with: ""
---

# codegen · Execution plan (`polyglot-codegen`)

Read [the technical architecture](../../../polyglot/architecture.md) and [the polyglot roadmap](../../../polyglot/roadmap.md). Dependencies, write scope, and external gates are recorded in frontmatter; criteria and test plans live in the effort directory below.

- [E1.0.1-zig-cpp-ts-codegen](../../../polyglot/stories/layer1-polyglot-codegen/efforts/E1.0.1-zig-cpp-ts-codegen/effort.md)

## Integration and closeout

Wait for `c-abi/c-slab-abi` to finalize `protoarc_c.h` v3 (`protoarc_view_read_bytes_into`, cursor helpers, `BLAKE3`/`PARC3`). Verify `cargo test -p protoarc-build --offline` (preserving existing Rust `NodeView` and projected view goldens with zero proc-macros and zero external build-tool invocations). Rename `proposed-polyglot-codegen/` to `E<group>/`, update `E1.*` placeholders, close `E1.F1` in [followups.md](../followups.md), and write `E<group>-evaluation.md`.
