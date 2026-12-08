---
kind: story
work_item: bindings
id: layer3-zig-bridge
name: "Zig std.mem.Allocator slab bridge, RAII views, and MCP/ACP demo"
consumer: binding-author
acceptance: [E1.A1, E1.A2]
invest:
  independent: "Depends on c-slab-abi (protoarc_c.h v3 + libprotoarc_c), polyglot-codegen (Zig codegen), and zig toolchain provisioning."
  negotiable: "Whether Zig typed views live in a standalone module alongside generated files or re-export generated structs inside root.zig remains negotiable."
  valuable: "Zig authors can stage ProtoArc payloads using standard std.mem.Allocator APIs, commit sealed slabs, and read mcp_v1/acp_v1 fields zero-copy with defer deinit()."
  estimable: "One small landing inside bindings/zig/** once zig is installed via mise and c-slab-abi + polyglot-codegen land."
  testable: "zig build test running allocator staging/commit, non-contiguous byte fallback, and mcp_v1/acp_v1 TreeHash parity tests."
competes_with: ""
retroactive: false
---

# polyglot · Zig std.mem.Allocator slab bridge, RAII views, and MCP/ACP demo · Story

**Owner:** `binding-author` / `implementer`. The consumer and INVEST draft (except Small) live in frontmatter per [the methodology README](../../../README.md); Small is answered in [the effort](efforts/E1.0.1-zig-allocator-and-mcp-acp-demo/effort.md). See [architecture](../../architecture.md) §5.2 and [roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | A Zig caller constructs payloads through a `std.mem.Allocator` backed by `ProtoarcSlabCtx` (`alloc`, `resize`, `remap`, `free`), commits a sealed canonical slab via `slab.commit()`, and verifies the returned `[32]u8` `TreeHash` matches Rust. |
| E1.A2 | A Zig caller opens `View`, `Draft`, and `SealedReader` handles with `defer deinit()`, reads generated `mcp.v1.ToolResult` and `acp.v1.SessionUpdate` fields as zero-copy `[]const u8` slices, and transparently falls back to copying via `protoarc_view_read_bytes_into` when `PROTOARC_ERR_NOT_CONTIGUOUS` occurs. |

## Efforts

- [E1.0.1-zig-allocator-and-mcp-acp-demo](efforts/E1.0.1-zig-allocator-and-mcp-acp-demo/effort.md)
