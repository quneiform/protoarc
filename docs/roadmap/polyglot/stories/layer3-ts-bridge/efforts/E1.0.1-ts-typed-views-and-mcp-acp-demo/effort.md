---
kind: effort
work_item: bindings
status: draft
id: E1.0.1-ts-typed-views-and-mcp-acp-demo
name: "TypeScript typed views, GC-safe ArrayBuffer pinning, and MCP/ACP demo"
acceptance: [E1.A1, E1.A2]
invest:
  small: "Single landing scoped strictly to bindings/ts/** (negotiable backend wiring pending ts-ffi-spike, package.json, tsconfig.json, src/**, test/**, examples/mcp_acp_demo.ts)."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-c/include/protoarc_c.h
competes_with: ""
retroactive: false
---

# bindings · TypeScript typed views, GC-safe ArrayBuffer pinning, and MCP/ACP demo · Effort

**Owner:** `implementer`. Consumer, criteria, and negotiable framing live in [the story](../../story.md) ([methodology](../../../../../README.md)). Gated on `ts-ffi-spike` ([bindings/E1.F3](../../../../../work-items/bindings/followups.md)); execution order lives in [the proposed plan](../../../../../work-items/bindings/proposed-ts-bridge/plan.md). Companion files: [brief](brief.md) and [assessment](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| `bindings/ts` package implementing the backend selected by `ts-ffi-spike`, typed `mcp_v1`/`acp_v1` wrappers, GC-safe `Uint8Array` pinning, and MCP/ACP demo | `implementer` | 2–4 days; assumes `ts-ffi-spike` settled `ts-ffi-backend` (`bindings/E1.F3`) and `c-slab-abi` + `polyglot-codegen` have landed |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `node v22.14.0`, `pnpm 10.14.0`, `libprotoarc_c.{dylib,so}` (`--features mmap-sealed`), generated TS wrappers for `fixtures/mcp_v1.proto` & `fixtures/acp_v1.proto`, multi-leaf payload (> `chunk_size`) | Run `pnpm --filter @protoarc/ts exec tsc --noEmit` and `node --test` executing `mcp_v1.ToolResult` & `acp_v1.SessionUpdate` view reads, `SlabCtx` commit, and multi-leaf `PROTOARC_ERR_NOT_CONTIGUOUS` reads. | `protoarc_abi_version() == 3` verified on load; zero TypeScript errors; committed `TreeHash` matches Rust; multi-leaf fallback returns complete `Uint8Array`. |
| E1.A2 | `node --expose-gc` stress harness allocating 1,000+ views/slices | Run `node --expose-gc --test` closing `View`/`SealedReader` handles *before* reading retained `Uint8Array` slices and subsequently forcing `global.gc()`. | Zero ASan/UAF faults, byte contents remain intact until JS drops `Uint8Array` references and GC collects finalizers, and refcount returns to zero cleanly. |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| *(Not yet started)* | — | — |
