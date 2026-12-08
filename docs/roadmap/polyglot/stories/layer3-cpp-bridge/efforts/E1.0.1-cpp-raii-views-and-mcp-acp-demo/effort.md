---
kind: effort
work_item: bindings
status: draft
id: E1.0.1-cpp-raii-views-and-mcp-acp-demo
name: "Header-only C++17/20 RAII bridge, noexcept callbacks, and MCP/ACP demo"
acceptance: [E1.A1, E1.A2]
invest:
  small: "Single landing scoped strictly to bindings/cpp/** (include/protoarc/protoarc.hpp, tests/**, examples/mcp_acp_demo.cpp)."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-c/include/protoarc_c.h
competes_with: ""
retroactive: false
---

# bindings · Header-only C++17/20 RAII bridge, noexcept callbacks, and MCP/ACP demo · Effort

**Owner:** `implementer`. Consumer, criteria, and the rest of the INVEST draft live in [the story](../../story.md) ([methodology](../../../../../README.md)). Open questions and defects are tracked in [follow-ups](../../../../../work-items/bindings/followups.md); execution order lives in [the proposed plan](../../../../../work-items/bindings/proposed-cpp-bridge/plan.md). Companion files: [brief](brief.md) and [assessment](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| Header-only `bindings/cpp/include/protoarc/protoarc.hpp` + C++20 unit tests + `examples/mcp_acp_demo.cpp` | `implementer` | 2–3 days; assumes `c-slab-abi` + `polyglot-codegen` have landed and compiles directly with Apple `clang++ 21.0.0` |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `clang++ -std=c++20 -Wall -Wextra -Werror`, `libprotoarc_c.a` (`--features mmap-sealed`), throwing C++ callback mocks | Compile and run `bindings/cpp/tests/` invoking `View::open`, `Draft`, `SlabCtx`, `SealedReader`, and callbacks that throw `std::runtime_error` inside `read_chunk`, `put_chunk`, and `alloc`. | `protoarc_abi_version() == 3` passes; throwing callbacks never abort or unwind across FFI (`noexcept` trampolines return `{nullptr, 0}` / `-1` / `nullptr`, surfacing `PROTOARC_ERR_MISSING_CHUNK` / `PROTOARC_ERR_STORE` / `PROTOARC_ERR_ALLOC`); ASan/UBSan run reports 0 leaks. |
| E1.A2 | Generated `mcp_v1` and `acp_v1` C++ headers from `polyglot-codegen`, multi-leaf payload (> `chunk_size`) | Compile and run `bindings/cpp/examples/mcp_acp_demo.cpp` staging `mcp_v1.ToolResult` & `acp_v1.SessionUpdate` via `SlabCtx`, reading zero-copy `std::string_view` / `std::span<const uint8_t>`, and reading multi-leaf fields. | Single-leaf reads point inside sealed slab pages (zero copy); multi-leaf `PROTOARC_ERR_NOT_CONTIGUOUS` fallback returns exact `std::vector<uint8_t>`; committed 32-byte `TreeHash` matches Rust `protoarc-codec`. |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| *(Not yet started)* | — | — |
