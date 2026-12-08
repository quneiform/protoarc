---
kind: effort
work_item: bindings
status: draft
id: E1.0.1-zig-allocator-and-mcp-acp-demo
name: "Zig std.mem.Allocator slab bridge, RAII views, and MCP/ACP demo"
acceptance: [E1.A1, E1.A2]
invest:
  small: "Single landing scoped strictly to bindings/zig/** (build.zig, src/root.zig, examples/mcp_acp_demo.zig)."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-c/include/protoarc_c.h
competes_with: ""
retroactive: false
---

# bindings · Zig std.mem.Allocator slab bridge, RAII views, and MCP/ACP demo · Effort

**Owner:** `implementer`. Consumer, criteria, and the rest of the INVEST draft live in [the story](../../story.md) ([methodology](../../../../../README.md)). Open questions and defects are tracked in [follow-ups](../../../../../work-items/bindings/followups.md); execution order lives in [the proposed plan](../../../../../work-items/bindings/proposed-zig-bridge/plan.md). Companion files: [brief](brief.md) and [assessment](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| `bindings/zig` `build.zig`, `src/root.zig` (`std.mem.Allocator` vtable, `View`, `Draft`, `SealedReader`), and `examples/mcp_acp_demo.zig` | `implementer` | 2–3 days; assumes `zig` is installed via `mise` (`toolchain-zig`) and `c-slab-abi` + `polyglot-codegen` have landed |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `zig` installed via `mise`, `libprotoarc_c.{a,dylib}` built with `--features mmap-sealed`, `ProtoarcSlabCtx` C-ABI | Run `zig build test` inside `bindings/zig` exercising `std.ArrayList` / `std.io.Writer` allocations over `SlabAllocator`, `resize`, `free`, failed commit poisoning + `reset()`, and `commit()`. | `SlabAllocator` returns aligned pointers, commits canonical leaf and `mcp_v1.ToolResult` wire payloads with `[32]u8` `TreeHash` matching Rust, and rejects post-commit/poisoned allocations cleanly. |
| E1.A2 | Generated Zig modules from `fixtures/mcp_v1.proto` & `fixtures/acp_v1.proto`, multi-leaf payload (> `chunk_size`) | Run `zig build test` and `zig build run-demo` opening `View` and `SealedReader` over sealed slabs, reading inline, single-leaf (`[]const u8`), and multi-leaf (`PROTOARC_ERR_NOT_CONTIGUOUS`) fields. | `protoarc_abi_version() == 3` check passes; single-leaf slices match slab pointer addresses (zero-copy); multi-leaf read succeeds via allocator copy fallback; `defer deinit()` leaks zero handles. |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| *(Not yet started)* | — | — |
