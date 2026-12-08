---
kind: effort
work_item: build-infra
status: draft
id: E1.0.1-just-mise-cargo-zig-pnpm-wiring
name: "Wire justfile, mise.toml, pnpm-workspace, and sealed-build CI checks"
acceptance: [E1.A1, E1.A2]
invest:
  small: "Single landing scoped to root justfile, mise.toml, pnpm-workspace.yaml, binding build hook flags (bindings/zig/build.zig, bindings/ts/package.json), and CI workflows."
specs:
  - docs/roadmap/polyglot/build-system-eval.md
  - docs/roadmap/polyglot/architecture.md
competes_with: ""
retroactive: false
---

# build-infra · Wire justfile, mise.toml, pnpm-workspace, and sealed-build CI checks · Effort

**Owner:** `implementer`. Consumer, criteria, and the rest of the INVEST draft live in [the story](../../story.md) ([methodology](../../../../../README.md)). Open questions are tracked in [follow-ups](../../../../../work-items/build-infra/followups.md); execution order lives in [the proposed plan](../../../../../work-items/build-infra/proposed-polyglot-build/plan.md). Companion files: [brief](brief.md) and [assessment](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| `mise.toml` toolchain pins + `justfile` polyglot recipes + `pnpm-workspace.yaml` + stripped-`PATH` sealed Cargo CI verification | `implementer` | 1–2 days; assumes all Layer 1–3 crates and `bindings/{zig,cpp,ts}` have landed and `zig` is pinned in `mise.toml` |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `just 1.58.0`, `mise 2026.9.0`, `cargo 1.100.0`, Apple `clang++ 21.0.0`, `node v22.14.0`, `pnpm 10.14.0`, `zig` pinned in `mise.toml` | Run `mise install`, `pnpm install --frozen-lockfile`, `just ci`, and `just demo-mmap` passing `PROTOARC_C_LIB_DIR` and `PROTOARC_C_INCLUDE_DIR` per the artifact contract. | All Rust, C11, Zig (`zig build test`), C++ (`clang++ -std=c++20`), TypeScript (`tsc --noEmit` + `node --test`), and 5-process `mmap` integration checks exit `0`. |
| E1.A2 | Clean environment with `PATH` containing only Rust (`cargo`/`rustc`) + system C11 `cc` (`zig`, `node`, `pnpm`, `just`, `mise`, `bazel` absent) | Run `cargo test --workspace --offline`, `cargo test -p protoarc-tree --features mmap-sealed --offline`, `cargo test -p protoarc --features mmap --offline`, and `cargo test -p protoarc-c --features mmap-sealed --offline`; grep `crates/*/build.rs` for external tool calls. | All Rust offline tests pass with 0 failures and 0 invocations of `just`, `mise`, `zig`, `node`, `pnpm`, or `bazel`. |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| *(Not yet started)* | — | — |
