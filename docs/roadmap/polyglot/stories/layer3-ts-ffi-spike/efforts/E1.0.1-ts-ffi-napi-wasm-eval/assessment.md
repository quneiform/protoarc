---
kind: assessment
work_item: bindings
effort: E1.0.1-ts-ffi-napi-wasm-eval
---

# bindings · Spike: evaluate C N-API, Node/Bun FFI, and WASM for bindings/ts · Assessment

Assessed against `crates/protoarc-c/include/protoarc_c.h` and local host inventory (`node v22.14.0`, `pnpm 10.14.0`, Apple `clang++ 21.0.0`; `bun`, `node-gyp`, `tsc`, `wasm-pack` absent).

| Question | Assessment |
|---|---|
| Architectural fit | A C N-API addon links `libprotoarc_c` + `protoarc_c.h` directly in C/C++ without pulling `napi-rs` into Rust `Cargo.lock`, preserving the Rust Core Sealed-Build Zero-Leakage Invariant while exposing zero-copy `Uint8Array` external buffers and native `mmap`. |
| Major friction or mismatch | (1) `napi_create_external_arraybuffer` leaves `Uint8Array` pointing directly into slab/view memory; if JS calls `view.close()` before V8 runs `napi_finalize`, accessing that `Uint8Array` triggers UAF unless the external buffer holds its own refcount/pin (`Arc<SlabPin>` or C++ shared refcount wrapper keeping the backing mapping alive until all finalizers run). (2) `bun` and `wasm-pack` are not installed on the host. |
| Impact and options | Directly gates `layer3-ts-bridge` and `mmap-cache-demo` Reader 4. Option 1: C N-API addon compiled via `clang++` / `node-gyp` with refcounted view/slab backing. Option 2: `koffi` FFI with explicit copy-out or wrapper handle table. Option 3: WASM (sacrifices `mmap` and zero-copy). |
| Decision and validation | Run the bounded spike comparing Options 1–3 with `node --expose-gc` UAF stress and `pa_sealed_reader_open` checks, then record the final choice in `bindings/E1.F3`. |
| Planning consequence | `layer3-ts-bridge` remains strictly gated on this spike's completion and keeps backend specifics negotiable. |
