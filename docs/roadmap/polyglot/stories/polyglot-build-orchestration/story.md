---
kind: story
work_item: build-infra
id: polyglot-build-orchestration
name: "Polyglot just + mise + cargo + zig + pnpm build orchestration & sealed-build verification"
consumer: maintainer
acceptance: [E1.A1, E1.A2]
invest:
  independent: "Depends on c-slab-abi, polyglot-codegen, zig-bridge, cpp-bridge, ts-bridge, and mmap-cache-demo so all language packages and demo binaries exist to wire together."
  negotiable: "Exact justfile recipe names and CI workflow matrix triggers remain negotiable while keeping the generic artifact contract fixed."
  valuable: "Maintainers can pin toolchains with mise, run all Rust, C11, Zig, C++, TypeScript, and 5-process mmap tests from one entry point, and guarantee sealed Cargo --offline builds never leak polyglot tools."
  estimable: "One small landing touching root orchestration files (justfile, mise.toml, pnpm-workspace.yaml) and CI workflow config without altering Rust crate logic."
  testable: "just ci / just demo-mmap plus stripped-PATH cargo test --workspace --offline verification."
competes_with: ""
retroactive: false
---

# polyglot · Polyglot just + mise + cargo + zig + pnpm build orchestration & sealed-build verification · Story

**Owner:** `maintainer` / `implementer`. Consumer and INVEST draft (except Small) live in frontmatter per [the methodology README](../../../README.md); Small is answered in [the effort](efforts/E1.0.1-just-mise-cargo-zig-pnpm-wiring/effort.md). See [the build-system evaluation](../../build-system-eval.md) and [roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | A maintainer runs `mise install` and `just ci` / `just demo-mmap` on a clean checkout to build `libprotoarc_c.{a,dylib,so}`, run `protoarc-build` codegen, and pass Rust, C11, Zig, C++, TypeScript, and 5-process `mmap` demo suites via the stable artifact contract. |
| E1.A2 | In a stripped `PATH` environment lacking `just`, `mise`, `zig`, `node`, `pnpm`, and `bazel`, every Rust core crate (`protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-codec`, `protoarc-build`, `protoarc-c`, `protoarc-cel`, `protoarc-rpc`) builds and passes `cargo test --workspace --offline` (plus `mmap` and `mmap-sealed` suites) with zero `build.rs` polyglot tool invocations. |

## Efforts

- [E1.0.1-just-mise-cargo-zig-pnpm-wiring](efforts/E1.0.1-just-mise-cargo-zig-pnpm-wiring/effort.md)
