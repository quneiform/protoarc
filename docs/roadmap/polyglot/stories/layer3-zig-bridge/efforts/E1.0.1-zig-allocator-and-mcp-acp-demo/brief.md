---
kind: brief
work_item: bindings
effort: E1.0.1-zig-allocator-and-mcp-acp-demo
---

# bindings · Zig std.mem.Allocator slab bridge, RAII views, and MCP/ACP demo · Brief

Read [architecture](../../../../architecture.md) §5.2, [effort](effort.md), and [assessment](assessment.md). Task order and `write_scope` are in [the proposed plan](../../../../../work-items/bindings/proposed-zig-bridge/plan.md).

**Agent brief:** Author `bindings/zig/build.zig`, `bindings/zig/src/root.zig`, and `bindings/zig/examples/mcp_acp_demo.zig`. Wire `build.zig` to locate `libprotoarc_c` and `crates/protoarc-c/include/protoarc_c.h` via `PROTOARC_C_LIB_DIR` / `PROTOARC_C_INCLUDE_DIR` (with repo-relative defaults). Implement `SlabAllocator` (`std.mem.Allocator` vtable wrapping `pa_slab_alloc`, `pa_slab_resize`, `pa_slab_free`, `pa_slab_commit`, and `pa_slab_reset`), RAII `View`, `Draft`, and `SealedReader` (`defer deinit()`), and zero-copy `[]const u8` field readers with `protoarc_view_read_bytes_into` fallback on `PROTOARC_ERR_NOT_CONTIGUOUS`. Assert `protoarc_abi_version() == PROTOARC_C_ABI_VERSION` on init. Never modify Rust `Cargo.toml` or `build.rs` files.

**Handoff:** Passing `zig build test` and `zig build run-demo` inside `bindings/zig`, consumed by `mmap-cache-demo` (Reader 2 Zig JSON-RPC edge) and `polyglot-build`.
