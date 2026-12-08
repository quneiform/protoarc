---
kind: plan
work_item: build-infra
status: draft
tasks:
  - id: E1.0.1-just-mise-cargo-zig-pnpm-wiring
    depends_on: []
    gate: "c-abi/c-slab-abi, codegen/polyglot-codegen, bindings/zig-bridge, bindings/cpp-bridge, bindings/ts-bridge, rpc/mmap-cache-demo, toolchain-zig"
    write_scope:
      - "justfile"
      - "mise.toml"
      - "pnpm-workspace.yaml"
      - "bindings/zig/build.zig"
      - "bindings/ts/package.json"
      - ".github/workflows/**"
competes_with: ""
---

# build-infra · Proposed Execution Plan (`polyglot-build`)

Read [build-system-eval](../../../polyglot/build-system-eval.md) and [follow-ups](../followups.md). This proposed plan maps 1-to-1 to the `polyglot-build` step in [roadmap](../../../polyglot/roadmap.md); when started, this directory moves to `E<group>/plan.md` and `E1.*` placeholders rename to `E<group>.*`.

- [E1.0.1-just-mise-cargo-zig-pnpm-wiring](../../../polyglot/stories/polyglot-build-orchestration/efforts/E1.0.1-just-mise-cargo-zig-pnpm-wiring/effort.md)

## Task Order & Dependencies

1. **Gates:** Waits on `c-slab-abi`, `polyglot-codegen`, `zig-bridge`, `cpp-bridge`, `ts-bridge`, `mmap-cache-demo`, and `toolchain-zig` so every binding package and demo binary exists to wire.
2. **Toolchain manifest (`mise.toml`):** Pin `rust` (`1.88+`), `zig`, `node` (`22`), `pnpm` (`10`), and `just` versions matching [build-system-eval](../../../polyglot/build-system-eval.md).
3. **Orchestration (`justfile` & artifact contract):** Wire recipes for `rust-offline`, `c-abi`, `codegen`, `zig`, `cpp`, `ts`, `demo-mmap`, and `ci`, passing explicit `PROTOARC_C_LIB_DIR` and `PROTOARC_C_INCLUDE_DIR` per the generic external orchestrator seam.
4. **Zero-leakage enforcement:** Verify that `Cargo.toml` / `build.rs` contain zero references to `just`, `mise`, `zig`, `node`, `pnpm`, or `bazel`, and run `cargo test --workspace --offline` in a stripped `PATH` environment lacking polyglot tools.

## Integration and closeout

Record clean-room `just ci` and stripped-`PATH` `cargo test --workspace --offline` evidence in `effort.md`, write `E<group>-evaluation.md`, and close `build-infra/E1.F1` and `build-infra/E1.F2` in [follow-ups](../followups.md).
