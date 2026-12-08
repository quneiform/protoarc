---
kind: brief
work_item: rpc
effort: E1.0.1-mmap-multi-process-demo
---

# rpc · E1.0.1-mmap-multi-process-demo · Brief

Read [the technical architecture](../../../../architecture.md) (§4.2–4.3), [effort.md](effort.md), [assessment.md](assessment.md), and [followups.md](../../../../../work-items/rpc/followups.md). Task order and `write_scope` live in [plan.md](../../../../../work-items/rpc/proposed-mmap-cache-demo/plan.md).

**Agent brief:** **Wait for `tree/mmap-reader-spike`, `rpc/protoarc-rpc`, `bindings/zig-bridge`, `bindings/cpp-bridge`, and `bindings/ts-bridge` before starting.** Assemble the 5-process cross-process `mmap` caching demo: (1) Rust writer committing `mcp.v1.ToolResult`/`acp.v1.SessionUpdate` to `MmapSealedStore` and atomically updating `roots.manifest`; (2) Rust REST reader (`protoarc-rpc` `RestJson` + `MmapSealedReader` + `FragmentCache` `ETag`/`304`); (3) Zig JSON-RPC 2.0 reader (`pa_sealed_reader_*` + generated Zig `ProtoarcView`s); (4) C++ gRPC reader (`pa_sealed_reader_*` + generated C++ views + self-contained POSIX/HTTP2 5-byte gRPC framing); and (5) TypeScript client/reader exercising all three servers. Resolve `rpc/E1.F3`.

**Handoff:** Consumed by `build-infra/polyglot-build` (`just demo-mmap`). Capture `vmmap`/`smaps` shared-page evidence, `mprotect(PROT_WRITE) == EACCES` checks, and `304 Not Modified` logs in `effort.md`.
