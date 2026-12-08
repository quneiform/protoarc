---
kind: effort
work_item: rpc
status: draft
id: E1.0.1-mmap-multi-process-demo
name: "Wire 5-process cross-language mmap caching server demo & verification"
acceptance: [E1.A1, E1.A2, E1.A3]
invest:
  small: "Single integration landing adding demo binaries/scripts under crates/protoarc-rpc/examples/ and bindings/{zig,cpp,ts}/examples/ without altering core crate ABI contracts."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-tree/src/sealed.rs
  - crates/protoarc-c/include/protoarc_c.h
competes_with: ""
retroactive: false
---

# rpc · E1.0.1-mmap-multi-process-demo · Effort

**Gated on `tree/mmap-reader-spike` (`mmap-manifest-protocol`); manifest polling/watch mechanics are negotiable.** Small is in frontmatter; the consumer, acceptance criteria, and remaining INVEST fields are in [story.md](../../story.md). Track `rpc/E1.F3` in [followups.md](../../../../../work-items/rpc/followups.md). See [brief.md](brief.md) and [assessment.md](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| 1 writer (`MmapSealedStore` + `roots.manifest`) + 4 reader/client processes (Rust REST, Zig JSON-RPC, C++ gRPC, TypeScript client) + end-to-end integration test | implementer | 1 integration landing (~2-3 days) once `mmap-reader-spike`, `protoarc-rpc`, `zig-bridge`, `cpp-bridge`, and `ts-bridge` have landed; assumes `zig` and `node`/`pnpm` installed |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | Shared temp slab directory; writer commits `mcp.v1.ToolResult` + `acp.v1.SessionUpdate` (`PARC3`, `SHA256`+`BLAKE3`) and seals slabs + updates `roots.manifest`; `libprotoarc_c` built with `--features mmap-sealed` | Spawn writer + Rust REST + Zig JSON-RPC + C++ gRPC processes; trigger incremental `roots.manifest` update and invoke each reader's `mprotect(PROT_WRITE)` self-check | All 3 server readers discover new `seq` + `TreeHash` without `LOCK_EX` errors, map `0444` `slabs/<id>.bin` `PROT_READ`, and observe `EACCES` on `mprotect(PROT_WRITE)` |
| E1.A2 | Running writer + Rust + Zig + C++ processes mapping the shared slab directory | Capture OS process map inspection (`vmmap -v <pid>` / `lsof` on macOS or `/proc/<pid>/smaps` on Linux) during active serving | Inspection output confirms identical backing slab file path / inode mapped read-only (`r--` / `PROT_READ`) across all 4 server/writer PIDs |
| E1.A3 | Running Rust REST (`std-server`), Zig JSON-RPC, and C++ gRPC endpoints + TypeScript client (`bindings/ts`) | Execute TypeScript client scenario: fetch REST JSON/YAML/TOML (`ETag`), re-request with `If-None-Match` (`304 Not Modified`), query Zig JSON-RPC and C++ gRPC, and inspect shared slab slice if supported by `ts-ffi-backend` | REST returns `304 Not Modified` on ETag match; JSON-RPC, gRPC, and REST responses decode identical `ToolResult`/`SessionUpdate` fields and `TreeHash` |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| Pending (`proposed`, gated on `mmap-reader-spike`) | Unrecorded | Pending end-to-end 5-process demo run |
