---
kind: story
work_item: bindings
id: layer3-cpp-bridge
name: "Header-only C++17/20 RAII bridge, noexcept callbacks, and MCP/ACP demo"
consumer: binding-author
acceptance: [E1.A1, E1.A2]
invest:
  independent: "Depends only on c-slab-abi (protoarc_c.h v3 + libprotoarc_c) and polyglot-codegen (C++ codegen); Apple clang++ 21.0.0 is already installed on the host."
  negotiable: "Whether error reporting exposes std::expected (C++23) alongside exception-throwing/Status-returning C++17/20 overloads remains negotiable."
  valuable: "C++ authors gain leak-free move-only RAII wrappers over ProtoarcView/Draft/SlabCtx/SealedReader, exception-safe FFI callbacks, and zero-copy std::string_view/std::span views."
  estimable: "One small landing inside bindings/cpp/** using host clang++ 21.0.0 with zero external C++ dependencies."
  testable: "clang++ -std=c++20 -Wall -Wextra -Werror test binary linking libprotoarc_c and running callback exception isolation, SlabCtx commit, and mcp_v1/acp_v1 parity tests."
competes_with: ""
retroactive: false
---

# polyglot · Header-only C++17/20 RAII bridge, noexcept callbacks, and MCP/ACP demo · Story

**Owner:** `binding-author` / `implementer`. The consumer and INVEST draft (except Small) live in frontmatter per [the methodology README](../../../README.md); Small is answered in [the effort](efforts/E1.0.1-cpp-raii-views-and-mcp-acp-demo/effort.md). See [architecture](../../architecture.md) §5.3 and [roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | A C++17/20 caller wraps `ProtoarcView`, `ProtoarcDraft`, `ProtoarcSlabCtx`, and `ProtoarcSealedReader` in move-only RAII objects via `bindings/cpp/include/protoarc/protoarc.hpp`, and a throwing C++ `read_chunk`/`put_chunk`/`alloc` callback is caught by a `noexcept` trampoline returning an error status without unwinding into Rust. |
| E1.A2 | A C++ caller reads generated `mcp.v1.ToolResult` and `acp.v1.SessionUpdate` fields as zero-copy `std::string_view` / `std::span<const uint8_t>` slices (with `std::vector<uint8_t>` fallback on `PROTOARC_ERR_NOT_CONTIGUOUS`), commits canonical slabs via `SlabCtx`, and matches Rust `TreeHash` digests. |

## Efforts

- [E1.0.1-cpp-raii-views-and-mcp-acp-demo](efforts/E1.0.1-cpp-raii-views-and-mcp-acp-demo/effort.md)
