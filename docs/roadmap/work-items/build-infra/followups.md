---
kind: issues
work_item: build-infra
status: draft
---

# build-infra · Follow-ups and issues

Prefix each ID with the tentative group placeholder (`E1.F1`) until the step starts and claims its group number `E<n>`. See [build-system-eval](../../polyglot/build-system-eval.md) and [roadmap](../../polyglot/roadmap.md).

| ID | Kind and status | Question, issue or next action | Owner or upstream issue | Affected effort and closure condition |
|---|---|---|---|---|
| E1.F1 | Decision · open (`toolchain-zig`) | Pin exact `zig` version in `mise.toml` alongside `rust`, `node`, `pnpm`, and `just`, and verify `pnpm install` for `bindings/ts` without altering `Cargo.lock` or breaking `cargo --offline`. | `implementer` | Gates `build-infra/E1.0.1` (`polyglot-build`); closed when `mise.toml` + `justfile` reproduce clean-room toolchain setup and build all targets. |
| E1.F2 | Issue · open | Enforce the Rust Core Sealed-Build Zero-Leakage Invariant (`cargo test --workspace --offline` passes with zero reliance on `just`, `mise`, `zig`, `node`, `pnpm`, or `bazel`) and validate the stable artifact contract (`libprotoarc_c.{a,dylib,so}`, `protoarc_c.h`, deterministic codegen paths). | `architecture-reviewer` | Closed by `build-infra/E1.0.1` passing both `just ci` and an isolated `PATH` sealed `cargo test --offline` check. |

Retain resolved rows with their outcome and verification link when `polyglot-build` lands.
