---
kind: issues
work_item: bindings
status: draft
---

# bindings · Follow-ups and issues

Prefix each ID with the tentative group placeholder (`E1.F1`) and keep sequential numbers across all `bindings` steps so proposed follow-ups never collide before starting. See [architecture](../../polyglot/architecture.md) and [roadmap](../../polyglot/roadmap.md).

| ID | Kind and status | Question, issue or next action | Owner or upstream issue | Affected effort and closure condition |
|---|---|---|---|---|
| E1.F1 | Decision · open (`toolchain-zig`) | `zig` is not installed on the local Darwin `arm64` host; confirm `mise.toml` `zig` pin and verify Zig `std.mem.Allocator` (`alloc`/`resize`/`remap`/`free`) semantics over `pa_slab_alloc`/`resize`/`free` + `pa_slab_commit`. | `implementer` | Gates `bindings/proposed-zig-bridge` (`zig-bridge`); closed when `zig build test` passes against `libprotoarc_c` with `mcp_v1`/`acp_v1` parity. |
| E1.F2 | Decision · open | Host lacks Homebrew `grpc++`/`nghttp2`/`protobuf`; confirm `bindings/cpp` keeps `protoarc.hpp` strictly header-only C++17/20 with `noexcept` callback trampolines and leaves the minimal HTTP/2-gRPC socket server self-contained over POSIX sockets. | `implementer` | Closed by `bindings/proposed-cpp-bridge` (`cpp-bridge`) passing `clang++ -std=c++20 -Wall -Wextra -Werror` tests and exception-safety checks. |
| E1.F3 | Decision · open (`ts-ffi-backend`) | Choose TypeScript FFI backend among C N-API addon (`napi_create_external_arraybuffer`), Node/Bun FFI (`koffi`/`bun:ffi`), and WASM (`wasm32-unknown-unknown` + `wasm-bindgen`) given `node v22.14.0` + `pnpm 10.14.0` (with `bun`/`tsc`/`node-gyp` not preinstalled globally). | `architecture-reviewer` | Closed by `bindings/proposed-ts-ffi-spike` (`ts-ffi-spike`) recording benchmark, GC lifetime safety, and `mmap` capability findings. |
| E1.F4 | Issue · open | Ensure `bindings/ts` `Uint8Array` views backed by external `ArrayBuffer` slices never suffer use-after-free when JS calls `view.close()` before V8 garbage collection runs (`Arc<SlabPin>` / view refcount pinning in finalizers). | `implementer` | Gated on `E1.F3`; closed by `bindings/proposed-ts-bridge` (`ts-bridge`) passing close-before-GC stress tests and `mcp_v1`/`acp_v1` parity. |

Retain resolved rows with their outcome and verification link as each `bindings` group closes.
