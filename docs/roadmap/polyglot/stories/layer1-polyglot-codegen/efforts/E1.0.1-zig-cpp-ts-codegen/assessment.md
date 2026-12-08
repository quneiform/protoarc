---
kind: assessment
work_item: codegen
effort: E1.0.1-zig-cpp-ts-codegen
---

# codegen · E1.0.1-zig-cpp-ts-codegen · Assessment

Assessed from [effort.md](effort.md) before scheduling in [plan.md](../../../../../work-items/codegen/proposed-polyglot-codegen/plan.md).

| Question | Assessment |
|---|---|
| Architectural fit | Reuses `crates/protoarc-build`'s existing `FileDescriptorSet` indexing (`pub(crate)` `MsgEntry`, `MapEntrySpec`, and presence/required-scalar helpers in `lib.rs`, plus `struct EnumInfo` at `projected.rs:100` once promoted from private to `pub(crate)`) so schema semantics (including closed vs open enums and sorted map key ordering) stay single-sourced across Rust, Zig, C++, and TypeScript. |
| Major friction or mismatch | (1) `protoarc_view_get_bytes` returns `PROTOARC_ERR_NOT_CONTIGUOUS` (`protoarc_c.h:267`) on multi-leaf values, requiring `protoarc-c` ABI v3's `protoarc_view_read_bytes_into` helper. (2) `zig` and `tsc` are not installed on the local Darwin host (`docs/roadmap/polyglot/roadmap.md` `## Basis` and `docs/roadmap/polyglot/architecture.md` §2), whereas `clang++ 21.0.0` is available—so `protoarc-build`'s Rust unit tests must remain runnable via `cargo --offline` without invoking `zig` or `tsc` in `build.rs`. |
| Impact and options | Sequence after `c-slab-abi` locks `protoarc_view_read_bytes_into` and cursor APIs in `protoarc_c.h`. Keep `protoarc-build` purely string-emitting (zero external toolchain execution during `cargo test`) while verifying C++ syntax with `clang++` in integration tests and full Zig/TS compilation in `zig-bridge` / `ts-bridge`. |
| Decision and validation | Emit pure deterministic source strings (`.zig`, `.hpp`, `.ts`) from `protoarc-build::Config` targeting `protoarc_c.h` v3 symbols, leaving Rust `build.rs` sealed and `--offline`-clean. Validate via golden tests + `clang++ -fsyntax-only` on `mcp_v1.proto` and `acp_v1.proto`. |
| Planning consequence | Sequence after `c-slab-abi`; runs in parallel with `protoarc-rpc`. Track emitted TS wrapper surface alignment in [followups.md](../../../../../work-items/codegen/followups.md). |
