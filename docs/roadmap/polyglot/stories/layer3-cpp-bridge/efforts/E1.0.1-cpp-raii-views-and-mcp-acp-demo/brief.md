---
kind: brief
work_item: bindings
effort: E1.0.1-cpp-raii-views-and-mcp-acp-demo
---

# bindings · Header-only C++17/20 RAII bridge, noexcept callbacks, and MCP/ACP demo · Brief

Read [architecture](../../../../architecture.md) §5.3, [effort](effort.md), and [assessment](assessment.md). Task order and `write_scope` are in [the proposed plan](../../../../../work-items/bindings/proposed-cpp-bridge/plan.md).

**Agent brief:** Author header-only `bindings/cpp/include/protoarc/protoarc.hpp` (targeting C++17/20, compiling cleanly under `clang++ -std=c++20 -Wall -Wextra -Werror`) plus `bindings/cpp/tests/` and `bindings/cpp/examples/mcp_acp_demo.cpp`. Wrap `ProtoarcView`, `ProtoarcDraft`, `ProtoarcSlabCtx`, and `ProtoarcSealedReader` in move-only `std::unique_ptr` RAII types, guard every C callback trampoline (`read_chunk`, `put_chunk`, `alloc`) with `noexcept` + `try { ... } catch (...)` per `protoarc_c.h` lines 23–26, expose `std::string_view` / `std::span<const uint8_t>` zero-copy getters with `std::vector<uint8_t>` fallback for `PROTOARC_ERR_NOT_CONTIGUOUS`, and verify `protoarc_abi_version() == PROTOARC_C_ABI_VERSION`.

**Handoff:** Passing `clang++ -std=c++20 -Wall -Wextra -Werror` test and demo binaries inside `bindings/cpp/`, consumed by `mmap-cache-demo` (Reader 3 C++ gRPC edge) and `polyglot-build`.
