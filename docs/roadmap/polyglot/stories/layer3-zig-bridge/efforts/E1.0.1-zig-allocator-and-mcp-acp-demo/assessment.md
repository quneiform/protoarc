---
kind: assessment
work_item: bindings
effort: E1.0.1-zig-allocator-and-mcp-acp-demo
---

# bindings · Zig std.mem.Allocator slab bridge, RAII views, and MCP/ACP demo · Assessment

Assessed against `crates/protoarc-c/include/protoarc_c.h` and local host toolchains (`zig` absent on Darwin `arm64`).

| Question | Assessment |
|---|---|
| Architectural fit | Zig's `@cImport("protoarc_c.h")` consumes plain C11 structs (`ProtoarcSlice`, `ProtoarcPathStep`, `ProtoarcChunkReader`) directly with zero glue headers, and Zig's `std.mem.Allocator` vtable (`alloc`, `resize`, `remap`, `free`) maps cleanly onto `pa_slab_alloc`/`resize`/`free`. |
| Major friction or mismatch | (1) `zig` is not currently installed on the host, so running `zig build test` is gated on `toolchain-zig`. (2) Zig `Allocator.resize` / `remap` expects alignment-preserving in-place growth or `false` (`null`) fallback, requiring `pa_slab_alloc`/`pa_slab_resize` to track multi-alloc slots cleanly rather than assuming a single bump pointer. (3) Multi-leaf `bytes`/`string` fields return `PROTOARC_ERR_NOT_CONTIGUOUS`, so Zig getters must distinguish borrowed zero-copy `[]const u8` vs allocator-backed fallback slices. |
| Impact and options | Affects `bindings/E1.F1`. Returning a tagged slice union (`Borrowed([]const u8)` vs `Owned(struct { slice, allocator })` or taking an optional fallback `std.mem.Allocator` in `getBytes`) prevents silent leaks while preserving zero-copy on single-leaf reads. |
| Decision and validation | Require `getBytesAlloc(allocator)` for arbitrary multi-leaf reads alongside `getBytesBorrowed()` for strict zero-copy callers, and verify `SlabAllocator` with `std.testing.checkAllAllocationFailures` / `zig build test`. |
| Planning consequence | Proceed in parallel with `cpp-bridge` and `ts-ffi-spike` once `c-slab-abi`, `polyglot-codegen`, and `toolchain-zig` are satisfied. |
