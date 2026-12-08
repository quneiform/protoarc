---
kind: plan
work_item: bindings
status: draft
tasks:
  - id: E1.0.1-cpp-raii-views-and-mcp-acp-demo
    depends_on: []
    gate: "c-abi/c-slab-abi, codegen/polyglot-codegen"
    write_scope:
      - "bindings/cpp/**"
competes_with: ""
---

# bindings · Proposed Execution Plan (`cpp-bridge`)

Read [architecture](../../../polyglot/architecture.md) §5.3 and [follow-ups](../followups.md). This proposed plan maps 1-to-1 to the `cpp-bridge` step in [roadmap](../../../polyglot/roadmap.md); when started, this directory moves to `E<group>/plan.md` and `E1.*` placeholders rename to `E<group>.*`.

- [E1.0.1-cpp-raii-views-and-mcp-acp-demo](../../../polyglot/stories/layer3-cpp-bridge/efforts/E1.0.1-cpp-raii-views-and-mcp-acp-demo/effort.md)

## Task Order & Dependencies

1. **Gates:** Requires `c-slab-abi` (`protoarc_c.h` v3 + `libprotoarc_c`) and `polyglot-codegen` (generated C++ typed bindings). Uses host Apple `clang++ 21.0.0` (`-std=c++20`) with zero external C++ packages (`grpc++`/`nghttp2` absent).
2. **Header-only RAII wrapper:** Author `bindings/cpp/include/protoarc/protoarc.hpp` wrapping `ProtoarcView`, `ProtoarcDraft`, `ProtoarcSlabCtx`, and `ProtoarcSealedReader` with move-only `std::unique_ptr` deleters, `std::string_view`/`std::span<const uint8_t>` views, `protoarc_view_read_bytes_into` fallback for `PROTOARC_ERR_NOT_CONTIGUOUS`, and `noexcept` callback trampolines catching C++ exceptions before returning across Rust FFI frames.
3. **Tests & MCP/ACP demo:** Author `bindings/cpp/tests/` (verifying exception-to-status isolation, poisoning rollback, and ABI version check) and `bindings/cpp/examples/mcp_acp_demo.cpp` exercising generated `mcp_v1`/`acp_v1` C++ views.

## Integration and closeout

Runs in parallel with `zig-bridge` and `ts-ffi-spike` (`bindings/cpp/**` is disjoint). Record `clang++ -std=c++20 -Wall -Wextra -Werror` test output in `effort.md`, write `E<group>-evaluation.md`, and update `bindings/E1.F2` in [follow-ups](../followups.md).
