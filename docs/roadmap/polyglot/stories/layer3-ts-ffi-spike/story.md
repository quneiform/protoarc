---
kind: story
work_item: bindings
id: layer3-ts-ffi-spike
name: "Spike: TypeScript FFI vs C N-API vs WASM backend selection"
consumer: binding-author
acceptance: [E1.A1, E1.A2]
invest:
  independent: "Depends only on c-slab-abi exposing libprotoarc_c.{a,dylib,so} and protoarc_c.h v3; runs in parallel with zig-bridge and cpp-bridge."
  negotiable: "All three backends (C N-API addon, koffi/bun:ffi, WASM) start on equal footing against explicit lifetime, mmap, and toolchain criteria."
  valuable: "Eliminates UAF, mmap-capability, and toolchain blind spots before investing in full TypeScript typed view generation and MCP/ACP demos."
  estimable: "Time-boxed to one bounded investigation inside bindings/ts/** using host node v22.14.0 and pnpm 10.14.0."
  testable: "Recorded trade-off matrix and runnable minimal prototype probing zero-copy Uint8Array reads, close-before-GC safety, and mmap support."
competes_with: ""
retroactive: false
---

# polyglot · Spike: TypeScript FFI vs C N-API vs WASM backend selection · Story

**Owner:** `binding-author` / `implementer`. This is a bounded spike story separated from [layer3-ts-bridge](../layer3-ts-bridge/story.md) per [the methodology README](../../../README.md). See [architecture](../../architecture.md) §5.4 and [roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | A recorded comparison matrix evaluates C N-API (`napi_create_external_arraybuffer`), Node/Bun FFI (`koffi`/`bun:ffi`), and WASM (`wasm32-unknown-unknown` + `wasm-bindgen`) on `node v22.14.0` + `pnpm 10.14.0` across zero-copy slice access, `view.close()`-before-GC safety, `pa_sealed_reader_*` cross-process `mmap`, and toolchain availability. |
| E1.A2 | An explicit decision settles `ts-ffi-backend` (`bindings/E1.F3`) and specifies the refcounting/finalizer contract required by `layer3-ts-bridge`, keeping prototype code only if it matches the selected backend. |

## Efforts

- [E1.0.1-ts-ffi-napi-wasm-eval](efforts/E1.0.1-ts-ffi-napi-wasm-eval/effort.md)
