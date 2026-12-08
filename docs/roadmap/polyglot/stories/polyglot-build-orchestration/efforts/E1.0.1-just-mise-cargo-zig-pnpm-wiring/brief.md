---
kind: brief
work_item: build-infra
effort: E1.0.1-just-mise-cargo-zig-pnpm-wiring
---

# build-infra · Wire justfile, mise.toml, pnpm-workspace, and sealed-build CI checks · Brief

Read [build-system-eval](../../../../build-system-eval.md), [effort](effort.md), and [assessment](assessment.md). Task order and `write_scope` are in [the proposed plan](../../../../../work-items/build-infra/proposed-polyglot-build/plan.md).

**Agent brief:** Implement root `mise.toml`, `justfile`, `pnpm-workspace.yaml`, and CI workflow definitions wiring `cargo`, `zig build`, `clang++`, and `pnpm` per [build-system-eval](../../../../build-system-eval.md). Pass explicit `PROTOARC_C_LIB_DIR`, `PROTOARC_C_INCLUDE_DIR`, and deterministic `protoarc-build` codegen output directories across stages. Strictly preserve the **Rust Core Sealed-Build Zero-Leakage Invariant**: never reference `just`, `mise`, `zig`, `node`, `pnpm`, or `bazel` from any Rust `Cargo.toml` or `build.rs`, and verify `cargo test --workspace --offline` passes in a stripped `PATH` without polyglot tools.

**Handoff:** Reproducible `just ci` and `just demo-mmap` entry points plus verified sealed Cargo offline builds across the entire `polyglot` roadmap bar.
