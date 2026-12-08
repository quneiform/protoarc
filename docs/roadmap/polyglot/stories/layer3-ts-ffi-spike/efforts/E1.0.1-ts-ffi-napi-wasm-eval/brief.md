---
kind: brief
work_item: bindings
effort: E1.0.1-ts-ffi-napi-wasm-eval
---

# bindings · Spike: evaluate C N-API, Node/Bun FFI, and WASM for bindings/ts · Brief

Read [architecture](../../../../architecture.md) §5.4, [effort](effort.md), and [assessment](assessment.md). Task order and `write_scope` are in [the proposed plan](../../../../../work-items/bindings/proposed-ts-ffi-spike/plan.md).

**Agent brief:** Execute a 2-day time-boxed spike inside `bindings/ts/**` evaluating (1) C N-API addon (`napi_create_external_arraybuffer` with refcounted `Arc<SlabPin>` / view finalizer, compiled directly with `clang++` + Node headers or `node-gyp` via `pnpm` without adding `napi` crates to Rust `Cargo.lock`), (2) `koffi`/`bun:ffi`, and (3) WASM (`wasm32-unknown-unknown`). Verify `view.close()`-before-GC safety with `node --expose-gc` and `pa_sealed_reader_open` cross-process `mmap` capability. Do NOT build full generated `mcp_v1`/`acp_v1` wrappers here—stop once the backend matrix and finalizer contract are verified.

**Handoff:** Settled `ts-ffi-backend` decision in `bindings/E1.F3` unblocking `layer3-ts-bridge`.
