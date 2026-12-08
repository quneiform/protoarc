---
kind: story
work_item: rpc
id: layer2-mmap-cache-demo
name: "Multi-process zero-copy mmap caching demo (Rust REST, Zig JSON-RPC, C++ gRPC, TS client)"
consumer: operator
acceptance: [E1.A1, E1.A2, E1.A3]
invest:
  independent: "Depends on mmap-reader-spike (MmapSealedReader + roots.manifest protocol), protoarc-rpc (RestJson + std-server), zig-bridge (pa_sealed_reader_*), cpp-bridge (pa_sealed_reader_*), and ts-bridge."
  negotiable: "Exact roots.manifest polling interval, notification mechanism (stat vs kqueue/inotify), and C++ HTTP/2-gRPC frame minimalism remain negotiable and gated on mmap-reader-spike's settled manifest protocol."
  valuable: "Operators can run 1 writer + 4 independent OS processes (Rust REST, Zig JSON-RPC, C++ gRPC, and TypeScript) sharing the exact same read-only physical slab pages zero-copy with ETag/304 short-circuiting."
  estimable: "One integration landing wiring the 5-process demo harness across protoarc-rpc and bindings/{zig,cpp,ts}, assuming zig and node toolchains are provisioned."
  testable: "End-to-end orchestration harness spawns all 5 OS processes, verifies mprotect(PROT_WRITE) == EACCES, inspects OS shared backing pages (vmmap / /proc/<pid>/smaps), and asserts payload/TreeHash parity and 304 Not Modified."
competes_with: ""
retroactive: false
---

# Polyglot · Cross-Process `mmap` Caching Server Demo · Story

**Gated on [layer2-mmap-reader-spike](../layer2-mmap-reader-spike/story.md) (`mmap-manifest-protocol`).** The manifest discovery cadence and reader refresh details are `negotiable` until `mmap-reader-spike` settles `tree/E1.F1` and `tree/E1.F2`. See [the methodology README](../../../README.md) and [the polyglot roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | Given 1 writer process (`MmapSealedStore`) sealing `mcp.v1.ToolResult` and `acp.v1.SessionUpdate` slabs and atomically updating `roots.manifest`, independent Reader 1 (Rust REST via `MmapSealedReader` + `protoarc-rpc`), Reader 2 (Zig JSON-RPC via `pa_sealed_reader_*`), and Reader 3 (C++ gRPC via `pa_sealed_reader_*`) map the newly committed `0444` `.bin` slab pages `PROT_READ` with zero `LOCK_EX` failures and verify `mprotect(PROT_WRITE) == EACCES`. |
| E1.A2 | OS-level memory inspection (`vmmap` on macOS or `/proc/<pid>/smaps` on Linux) across the writer, Rust, Zig, and C++ PIDs confirms the sealed slab file inode / physical pages are shared across all processes without copying slab contents into per-process heaps. |
| E1.A3 | Given the TypeScript client/reader (`bindings/ts`), requests across REST (`Accept: application/json|yaml|toml`, `If-None-Match` -> `304 Not Modified`), Zig JSON-RPC 2.0, and C++ gRPC return identical canonical payload fields and `TreeHash` values matching the writer's `roots.manifest`. |

## Efforts

- [E1.0.1-mmap-multi-process-demo](efforts/E1.0.1-mmap-multi-process-demo/effort.md)
