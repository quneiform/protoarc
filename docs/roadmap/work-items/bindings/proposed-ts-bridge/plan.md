---
kind: plan
work_item: bindings
status: draft
tasks:
  - id: E1.0.1-ts-typed-views-and-mcp-acp-demo
    depends_on: []
    gate: "c-abi/c-slab-abi, codegen/polyglot-codegen, bindings/ts-ffi-spike, bindings/E1.F3, ts-ffi-backend"
    write_scope:
      - "bindings/ts/**"
competes_with: ""
---

# bindings · Proposed Execution Plan (`ts-bridge`)

Read [architecture](../../../polyglot/architecture.md) §5.4 and [follow-ups](../followups.md). This proposed plan maps 1-to-1 to the `ts-bridge` step in [roadmap](../../../polyglot/roadmap.md); when started, this directory moves to `E<group>/plan.md` and `E1.*` placeholders rename to `E<group>.*`.

- [E1.0.1-ts-typed-views-and-mcp-acp-demo](../../../polyglot/stories/layer3-ts-bridge/efforts/E1.0.1-ts-typed-views-and-mcp-acp-demo/effort.md)

## Task Order & Dependencies

1. **Gates:** Strictly gated on `ts-ffi-spike` (`bindings/E1.F3` settling `ts-ffi-backend`), `c-slab-abi`, and `polyglot-codegen`. All backend-specific implementation steps below remain negotiable until `ts-ffi-spike` settles.
2. **Backend bridge:** Implement the `bindings/ts` package using the backend chosen in `ts-ffi-spike`, enforcing `protoarc_abi_version() == PROTOARC_C_ABI_VERSION` and safe lifetime pinning (`view.close()` before JS GC cannot cause use-after-free).
3. **Typed views, slab ctx & `PROTOARC_ERR_NOT_CONTIGUOUS` fallback:** Wire `protoarc-build`-generated TypeScript wrappers for `mcp_v1` and `acp_v1`, `SlabCtx` staging/commit, `SealedReader` (if supported by the chosen backend), and chunk-copy fallback for multi-leaf values.
4. **Tests & MCP/ACP demo:** Run `node --test` (plus `tsc --noEmit` via `pnpm` devDependency) including GC stress tests (`--expose-gc`) and `TreeHash` parity checks against Rust.

## Integration and closeout

Record verification output in `effort.md`, write `E<group>-evaluation.md`, and close `bindings/E1.F4` in [follow-ups](../followups.md).
