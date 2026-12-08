---
kind: plan
work_item: bindings
status: draft
tasks:
  - id: E1.0.1-ts-ffi-napi-wasm-eval
    depends_on: []
    gate: "c-abi/c-slab-abi"
    write_scope:
      - "bindings/ts/**"
competes_with: ""
---

# bindings · Proposed Execution Plan (`ts-ffi-spike`)

Read [architecture](../../../polyglot/architecture.md) §5.4 and [follow-ups](../followups.md). This proposed plan maps 1-to-1 to the `ts-ffi-spike` step in [roadmap](../../../polyglot/roadmap.md); when started, this directory moves to `E<group>/plan.md` and `E1.*` placeholders rename to `E<group>.*`.

- [E1.0.1-ts-ffi-napi-wasm-eval](../../../polyglot/stories/layer3-ts-ffi-spike/efforts/E1.0.1-ts-ffi-napi-wasm-eval/effort.md)

## Task Order & Dependencies

1. **Gate:** Requires `c-slab-abi` (`libprotoarc_c.{a,dylib,so}` + `protoarc_c.h` v3 with `pa_slab_*` and `pa_sealed_reader_*`).
2. **Bounded prototype evaluation:** Evaluate three candidate backends under `node v22.14.0` + `pnpm 10.14.0`:
   - C N-API addon (`napi_create_external_arraybuffer` with `Arc<SlabPin>` / refcounted view finalizer)
   - Node/Bun FFI (`koffi` / `bun:ffi`)
   - WASM (`wasm32-unknown-unknown` + `wasm-bindgen`)
3. **Record decision & closeout:** Measure zero-copy slice overhead, `view.close()`-before-GC use-after-free safety, cross-process `mmap` capability, and local toolchain cost; record the settling decision for `ts-ffi-backend` in `effort.md`, update `bindings/E1.F3` in [follow-ups](../followups.md), and keep prototype code only if the selected backend matches it.
