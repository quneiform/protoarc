---
kind: plan
work_item: rpc
status: draft
tasks:
  - id: E1.0.1-mmap-multi-process-demo
    depends_on: []
    gate: "tree/mmap-reader-spike, rpc/protoarc-rpc, bindings/zig-bridge, bindings/cpp-bridge, bindings/ts-bridge, mmap-manifest-protocol"
    write_scope: ["crates/protoarc-rpc/**", "bindings/zig/**", "bindings/cpp/**", "bindings/ts/**"]
competes_with: ""
---

# rpc · Execution plan (`mmap-cache-demo`)

Read [the technical architecture](../../../polyglot/architecture.md) and [the polyglot roadmap](../../../polyglot/roadmap.md). Dependencies, write scope, and external gates are recorded in frontmatter; criteria and test plans live in the effort directory below.

- [E1.0.1-mmap-multi-process-demo](../../../polyglot/stories/layer2-mmap-cache-demo/efforts/E1.0.1-mmap-multi-process-demo/effort.md)

## Integration and closeout

Wait for `tree/mmap-reader-spike` (`mmap-manifest-protocol`), `rpc/protoarc-rpc`, and all three language bridges (`zig-bridge`, `cpp-bridge`, `ts-bridge`). Run the 5-process integration test verifying `mprotect(PROT_WRITE) == EACCES`, shared physical slab pages across PIDs (`vmmap` / `/proc/<pid>/smaps`), and `ETag`/`304` + JSON-RPC + gRPC payload parity. Rename `proposed-mmap-cache-demo/` to `E<group>/`, update `E1.*` placeholders, close `E1.F3` in [followups.md](../followups.md), and write `E<group>-evaluation.md`.
