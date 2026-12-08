---
kind: plan
work_item: bindings
status: draft
tasks:
  - id: E1.0.1-zig-allocator-and-mcp-acp-demo
    depends_on: []
    gate: "c-abi/c-slab-abi, codegen/polyglot-codegen, toolchain-zig"
    write_scope:
      - "bindings/zig/**"
competes_with: ""
---

# bindings · Proposed Execution Plan (`zig-bridge`)

Read [architecture](../../../polyglot/architecture.md) §5.2 and [follow-ups](../followups.md). This proposed plan maps 1-to-1 to the `zig-bridge` step in [roadmap](../../../polyglot/roadmap.md); when started, this directory moves to `E<group>/plan.md` and `E1.*` placeholders rename to `E<group>.*`.

- [E1.0.1-zig-allocator-and-mcp-acp-demo](../../../polyglot/stories/layer3-zig-bridge/efforts/E1.0.1-zig-allocator-and-mcp-acp-demo/effort.md)

## Task Order & Dependencies

1. **Gates:** Requires `c-slab-abi` (`protoarc_c.h` v3 + `libprotoarc_c`), `polyglot-codegen` (generated Zig typed bindings), and `zig` toolchain availability (`toolchain-zig`).
2. **Build & C import:** Author `bindings/zig/build.zig` accepting `PROTOARC_C_LIB_DIR` and `PROTOARC_C_INCLUDE_DIR` (or repo-relative defaults) and linking `libprotoarc_c` + `@cImport("protoarc_c.h")` with startup `protoarc_abi_version() == PROTOARC_C_ABI_VERSION` check.
3. **Allocator & RAII wrappers:** Implement `bindings/zig/src/root.zig` exposing `SlabAllocator` (`std.mem.Allocator` vtable over `pa_slab_alloc`/`resize`/`free` + `commit()`), `View`, `Draft`, `SealedReader` (`defer deinit()`), and zero-copy `[]const u8` slice getters with `PROTOARC_ERR_NOT_CONTIGUOUS` fallback copy via `protoarc_view_read_bytes_into`.
4. **MCP/ACP demo:** Author `bindings/zig/examples/mcp_acp_demo.zig` exercising generated `mcp_v1.ToolResult` and `acp_v1.SessionUpdate` views and verifying `TreeHash` parity with Rust.

## Integration and closeout

Runs in parallel with `cpp-bridge` and `ts-ffi-spike` (`bindings/zig/**` is disjoint). Record `zig build test` evidence in `effort.md`, write `E<group>-evaluation.md`, and update `bindings/E1.F1` in [follow-ups](../followups.md).
