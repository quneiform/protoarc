---
kind: assessment
work_item: bindings
effort: E1.0.1-cpp-raii-views-and-mcp-acp-demo
---

# bindings · Header-only C++17/20 RAII bridge, noexcept callbacks, and MCP/ACP demo · Assessment

Assessed against `crates/protoarc-c/include/protoarc_c.h` and local host Apple `clang++ 21.0.0`.

| Question | Assessment |
|---|---|
| Architectural fit | `protoarc_c.h` wraps declarations in `extern "C"`, uses flat C11 structs, and documents exact callback error semantics, making a single header-only C++17/20 wrapper (`protoarc.hpp`) with zero CMake requirement (`clang++` direct invocation) an ideal fit. |
| Major friction or mismatch | (1) `protoarc_c.h` lines 23–26 forbid any C++ exception from crossing Rust FFI frames. (2) `protoarc_view_close` requires every `ProtoarcDraft` derived from that view to be freed first (`protoarc_c.h:257`); a C++ caller moving `View` and `Draft` out of order could violate drop order if not enforced. (3) Host lacks `cmake`, `grpc++`, and `nghttp2`. |
| Impact and options | Affects `bindings/E1.F2` and `mmap-cache-demo`. Keep `bindings/cpp` strictly header-only with `noexcept` callback wrappers and store a `View` lifetime guard or explicit parent-before-child documentation in `Draft`. |
| Decision and validation | Use `noexcept` `try/catch(...)` trampolines for all callbacks, keep `protoarc.hpp` C++17-compatible (with C++20 `std::span` guarded by `#if __cplusplus >= 202002L` or C++20 baseline), and validate with `clang++ -std=c++20 -fsanitize=address,undefined` in `bindings/cpp/tests/`. |
| Planning consequence | Proceed in parallel with `zig-bridge` and `ts-ffi-spike` once `c-slab-abi` and `polyglot-codegen` land; no external C++ dependencies required. |
