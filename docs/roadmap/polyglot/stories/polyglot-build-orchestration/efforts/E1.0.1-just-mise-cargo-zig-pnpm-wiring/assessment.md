---
kind: assessment
work_item: build-infra
effort: E1.0.1-just-mise-cargo-zig-pnpm-wiring
---

# build-infra · Wire justfile, mise.toml, pnpm-workspace, and sealed-build CI checks · Assessment

Assessed against [build-system-eval](../../../../build-system-eval.md), root `Cargo.toml`, and verified local host toolchains (`just 1.58.0`, `mise 2026.9.0`, `cargo 1.100.0`, Apple `clang++ 21.0.0`, `node v22.14.0`, `pnpm 10.14.0`).

| Question | Assessment |
|---|---|
| Architectural fit | `just` + `mise` already exist on the host and wrap native `cargo`, `zig build`, `clang++`, and `pnpm` cleanly without duplicating `Cargo.toml` or interfering with `protoc-bin-vendored 3.3.0` offline builds. |
| Major friction or mismatch | (1) `zig` must be provisioned via `mise.toml` (`toolchain-zig`). (2) Cargo outputs `libprotoarc_c.{a,dylib,so}` into `target/<profile>/`, while macOS `@rpath` / `DYLD_LIBRARY_PATH` vs Linux `LD_LIBRARY_PATH` / `-Wl,-rpath` differ when running dynamic FFI (`bindings/ts`) or binaries. (3) Rust core crates must remain 100% buildable without `just` or `mise` installed. |
| Impact and options | Affects `build-infra/E1.F1` and `build-infra/E1.F2`. Link static `libprotoarc_c.a` into Zig and C++ binaries (eliminating runtime rpath skew) and pass explicit `PROTOARC_C_LIB_DIR` + rpath/loader flags for dynamic TS addons. |
| Decision and validation | Use `libprotoarc_c.a` for Zig/C++ and `libprotoarc_c.{dylib,so}` for TS dynamic loading; validate both `just ci` and stripped-`PATH` `cargo test --workspace --offline`. |
| Planning consequence | Final step of the `polyglot` roadmap; runs after `c-slab-abi`, `polyglot-codegen`, `zig-bridge`, `cpp-bridge`, `ts-bridge`, and `mmap-cache-demo`. |
