---
kind: assessment
work_item: rpc
effort: E1.0.1-mmap-multi-process-demo
---

# rpc · E1.0.1-mmap-multi-process-demo · Assessment

Assessed from [effort.md](effort.md) before scheduling in [plan.md](../../../../../work-items/rpc/proposed-mmap-cache-demo/plan.md).

| Question | Assessment |
|---|---|
| Architectural fit | Proves the entire three-tier polyglot thesis end-to-end: one sealed `MmapSealedStore` shared read-only across Rust, Zig, C++, and TypeScript processes with protocol fan-out and `ETag`/`304` short-circuiting. |
| Major friction or mismatch | (1) Cannot run until `mmap-reader-spike` resolves `sealed.rs` `LOCK_EX`, `load()` cleanup, and Linux `Memfd` `.bin` visibility (`tree/E1.F1`, `tree/E1.F2`). (2) Host has no Homebrew `grpc++` or `libnghttp2` (`docs/roadmap/polyglot/roadmap.md` `## Basis` and `docs/roadmap/polyglot/architecture.md` §2), so Reader 3 (C++ gRPC) must use a minimal self-contained HTTP/2-over-TCP 5-byte gRPC frame server rather than linking external `libgrpc++`. (3) Reader 2 (Zig) and Reader 4 (TS) depend on `zig` and `node`/`pnpm` tooling. |
| Impact and options | Keep C++ gRPC server self-contained (cleartext HTTP/2 prior-knowledge + 5-byte gRPC length-prefix + `grpc-status: 0` trailer) so it builds cleanly with Apple `clang++ 21.0.0` alone and requires zero Homebrew installs. |
| Decision and validation | Sequence strictly behind `mmap-reader-spike`, `protoarc-rpc`, `zig-bridge`, `cpp-bridge`, and `ts-bridge`. Verify with 5-process integration test checking `EACCES`, OS shared-page mapping, and `ETag`/`304`. |
| Planning consequence | Gated on `tree/E1.F2` (`mmap-manifest-protocol`) and all 3 language bridges; tracked via `rpc/E1.F3` in [followups.md](../../../../../work-items/rpc/followups.md). |
