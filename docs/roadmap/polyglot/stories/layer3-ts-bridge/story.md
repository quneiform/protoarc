---
kind: story
work_item: bindings
id: layer3-ts-bridge
name: "TypeScript typed zero-copy views, slab commit, and MCP/ACP demo"
consumer: application-author
acceptance: [E1.A1, E1.A2]
invest:
  independent: "Gated on ts-ffi-spike settling ts-ffi-backend, plus c-slab-abi (libprotoarc_c) and polyglot-codegen (TS codegen)."
  negotiable: "Negotiable: exact binding transport (C N-API external ArrayBuffer vs koffi/FFI vs WASM), SealedReader exposure (if non-WASM), and npm packaging layout remain open until ts-ffi-spike settles ts-ffi-backend."
  valuable: "TypeScript applications can read mcp_v1.ToolResult and acp_v1.SessionUpdate payloads with zero-copy Uint8Array slices and stage/commit slabs with Rust TreeHash parity."
  estimable: "One small landing inside bindings/ts/** once ts-ffi-spike selects the backend and devDependencies (typescript, addon build tool) install via pnpm."
  testable: "node --test --expose-gc and tsc --noEmit running mcp_v1/acp_v1 parity, non-contiguous copy fallback, and close-before-GC UAF stress tests."
competes_with: ""
retroactive: false
---

# polyglot · TypeScript typed zero-copy views, slab commit, and MCP/ACP demo · Story

**Owner:** `application-author` / `implementer`. **Negotiable & gated:** backend implementation choices remain open until [layer3-ts-ffi-spike](../layer3-ts-ffi-spike/story.md) settles `ts-ffi-backend` (`bindings/E1.F3`). See [architecture](../../architecture.md) §5.4 and [roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | A TypeScript caller opens typed `mcp.v1.ToolResult` and `acp.v1.SessionUpdate` views over `libprotoarc_c`, reads inline, single-leaf, and multi-leaf (`PROTOARC_ERR_NOT_CONTIGUOUS` fallback) fields, and stages/commits payloads matching Rust `TreeHash` digests. |
| E1.A2 | Under `node --expose-gc`, closing a `View` or `SealedReader` handle (`view.close()`) while a returned `Uint8Array` remains reachable until later garbage collection completes with zero use-after-free crashes, dangling reads, or memory leaks (and exercises `pa_sealed_reader_*` if the settled backend supports native `mmap`). |

## Efforts

- [E1.0.1-ts-typed-views-and-mcp-acp-demo](efforts/E1.0.1-ts-typed-views-and-mcp-acp-demo/effort.md)
