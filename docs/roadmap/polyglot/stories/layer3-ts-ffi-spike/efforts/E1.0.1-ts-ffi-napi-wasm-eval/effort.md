---
kind: effort
work_item: bindings
status: draft
id: E1.0.1-ts-ffi-napi-wasm-eval
name: "Spike: evaluate C N-API, Node/Bun FFI, and WASM for bindings/ts"
acceptance: [E1.A1, E1.A2]
spike:
  question: "Which TypeScript binding architecture (C N-API addon vs koffi/bun:ffi vs WASM) best satisfies zero-copy Uint8Array slab views, close-before-GC UAF safety, cross-process mmap, and local node v22.14.0 + pnpm 10.14.0 readiness?"
  risk: "Choosing WASM breaks cross-process mmap and forces linear-memory copies; choosing raw FFI without Arc<SlabPin>/view refcounting causes use-after-free when JS calls view.close() before GC finalizers run."
  signal: "Select C N-API if a minimal clang++-compiled addon with napi_create_external_arraybuffer + Arc/refcounted finalizer passes node --expose-gc close-before-GC stress tests and pa_sealed_reader_open; select koffi only if N-API build friction exceeds value while still holding safe refcounts; reject WASM if cross-process mmap is required."
  bound: "2 days max inside bindings/ts/**; no edits to Rust Cargo.toml or protoarc-c crates."
  decision: "Settle open question ts-ffi-backend (bindings/E1.F3) and unblock ts-bridge with a concrete backend, build recipe, and finalizer ownership contract."
  keep: "Always keep the recorded comparison matrix and decision in assessment.md/followups.md; keep the prototype addon/harness only if N-API (or the chosen backend) is selected for ts-bridge."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-c/include/protoarc_c.h
competes_with: ""
retroactive: false
---

# bindings · Spike: evaluate C N-API, Node/Bun FFI, and WASM for bindings/ts · Effort

**Owner:** `implementer`. Consumer, criteria, and INVEST framing live in [the story](../../story.md) ([methodology](../../../../../README.md)). Track `ts-ffi-backend` in [follow-ups](../../../../../work-items/bindings/followups.md); execution order lives in [the proposed plan](../../../../../work-items/bindings/proposed-ts-ffi-spike/plan.md). Companion files: [brief](brief.md) and [assessment](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| Bounded prototype + comparison matrix settling `ts-ffi-backend` (`bindings/E1.F3`) | `implementer` | 1–2 days; runs on host `node v22.14.0` + `pnpm 10.14.0` + Apple `clang++ 21.0.0` (noting `bun`, `wasm-pack`, and global `tsc`/`node-gyp` are absent) |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `libprotoarc_c.{a,dylib}` (`--features mmap-sealed`), `node v22.14.0`, `pnpm 10.14.0`, Apple `clang++ 21.0.0` | Run bounded prototypes measuring (a) C N-API `napi_create_external_arraybuffer` compiled with `clang++` against Node headers, (b) `koffi` dynamic FFI (`bun:ffi` noted as missing `bun`), and (c) WASM copy overhead / `mmap` impossibility; test `view.close()` while a `Uint8Array` remains alive and trigger `global.gc()` via `node --expose-gc`. | Recorded latency/throughput table, toolchain footprint, and deterministic pass/fail on `view.close()`-before-GC and `pa_sealed_reader_open` across all 3 candidates. |
| E1.A2 | Prototype measurements from E1.A1 | Record settling decision in `bindings/E1.F3` ([follow-ups](../../../../../work-items/bindings/followups.md)), documenting chosen backend, `Arc<SlabPin>`/finalizer pinning model, and whether prototype files remain in `bindings/ts/`. | `ts-ffi-backend` closed with unambiguous instructions for `layer3-ts-bridge` and `polyglot-codegen` TS emitter alignment. |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| *(Not yet started)* | — | — |
