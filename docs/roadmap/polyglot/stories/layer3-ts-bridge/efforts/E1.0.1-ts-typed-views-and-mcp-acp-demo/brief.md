---
kind: brief
work_item: bindings
effort: E1.0.1-ts-typed-views-and-mcp-acp-demo
---

# bindings · TypeScript typed views, GC-safe ArrayBuffer pinning, and MCP/ACP demo · Brief

Read [architecture](../../../../architecture.md) §5.4, [effort](effort.md), and [assessment](assessment.md). Task order and `write_scope` are in [the proposed plan](../../../../../work-items/bindings/proposed-ts-bridge/plan.md).

**Agent brief:** Only begin after `ts-ffi-spike` (`bindings/E1.F3`) settles `ts-ffi-backend`, `c-slab-abi` lands ABI v3, and `polyglot-codegen` lands TS emitters. Implement `bindings/ts/**` over the backend chosen by `ts-ffi-spike`, enforcing `protoarc_abi_version() == PROTOARC_C_ABI_VERSION`, refcounted/GC-safe `Uint8Array` lifetime pinning (`view.close()` before V8 GC must never cause UAF), `PROTOARC_ERR_NOT_CONTIGUOUS` fallback copying, `SlabCtx` staging/commit, `SealedReader` integration (when supported by the settled backend), and the `mcp_v1`/`acp_v1` demo. Install TS/addon devDependencies via `pnpm` inside `bindings/ts` only—never modify Rust `Cargo.toml` or `Cargo.lock`.

**Handoff:** Passing `tsc --noEmit` and `node --expose-gc --test` inside `bindings/ts`, consumed by `mmap-cache-demo` (Reader 4 / Client) and `polyglot-build`.
