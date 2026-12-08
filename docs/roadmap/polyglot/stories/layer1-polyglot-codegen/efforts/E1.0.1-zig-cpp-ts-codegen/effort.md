---
kind: effort
work_item: codegen
status: draft
id: E1.0.1-zig-cpp-ts-codegen
name: "Add Zig, C++, and TypeScript codegen emitters to protoarc-build"
acceptance: [E1.A1, E1.A2]
invest:
  small: "Single landing scoped to crates/protoarc-build/** adding Zig, C++, and TypeScript target emitters and golden/compiler-checked tests without altering existing Rust Config outputs."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-build
  - crates/protoarc-c/include/protoarc_c.h
competes_with: ""
retroactive: false
---

# codegen · E1.0.1-zig-cpp-ts-codegen · Effort

Small is in frontmatter; the consumer, acceptance criteria, and remaining INVEST fields are in [story.md](../../story.md). Track open questions in [followups.md](../../../../../work-items/codegen/followups.md). See [brief.md](brief.md) and [assessment.md](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| `crates/protoarc-build` target emitters (`zig`, `cpp`, `ts`) emitting typed view/draft wrappers, compile-time `ProtoarcPathStep` constants, and `PROTOARC_ERR_NOT_CONTIGUOUS` fallback paths | implementer | 1 landing (~3-4 days) after `c-slab-abi` locks `protoarc_c.h` v3; assumes `#![forbid(unsafe_code)]` and zero proc-macros preserved |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `crates/protoarc-codec/fixtures/mcp_v1.proto` (`mcp.v1.ToolResult`, `mcp.v1.ContentBlock`) and `acp_v1.proto` (`acp.v1.SessionUpdate`, `acp.v1.ToolEvent`) compiled to `FileDescriptorSet` via `protoc-bin-vendored` | Run `cargo test -p protoarc-build --offline` checking golden output determinism, preserved Rust `generate_to_string` / `generate_projected_views_to_string` outputs, and syntax/type compilation of emitted `.hpp` via `clang++ -std=c++20 -fsyntax-only -Wall -Wextra -Werror` (and `.zig`/`.ts` when `zig`/`tsc` are present or via golden AST checks) | Generated `.zig`, `.hpp`, and `.ts` contain deterministic `ProtoarcPathStep` tables, enum variants, map/repeated accessors, and draft setters; existing Rust codegen golden hashes remain unchanged |
| E1.A2 | Multi-chunk `mcp.v1.ContentBlock.blob` (> chunk threshold) and inline `ContentBlock.text` packed into a `ProtoArc` and opened through `protoarc_view_open` | Run `cargo test -p protoarc-build --offline -- not_contiguous` + C++/Zig/TS emitted wrapper smoke tests exercising both contiguous `ProtoarcSlice` and `PROTOARC_ERR_NOT_CONTIGUOUS` copy fallback via `protoarc_view_read_bytes_into` | Inline/single-leaf reads return borrowed slice (`len` > 0 with zero copy); multi-leaf `blob` handles `PROTOARC_ERR_NOT_CONTIGUOUS` and returns exact byte sequence matching Rust `NodeView` |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| Pending (`proposed`, depends on `c-slab-abi`) | Unrecorded | Pending `cargo test -p protoarc-build --offline` |
