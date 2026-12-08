---
kind: plan
work_item: tree
status: draft
tasks:
  - id: E1.0.1-mmap-sealed-reader-spike
    depends_on: []
    gate: ""
    write_scope: ["crates/protoarc-tree/**", "docs/roadmap/polyglot/stories/layer2-mmap-reader-spike/**"]
competes_with: ""
---

# tree · Execution plan (`mmap-reader-spike`)

Read [the technical architecture](../../../polyglot/architecture.md) and [the polyglot roadmap](../../../polyglot/roadmap.md). Dependencies, write scope, and external gates are recorded in frontmatter; criteria and test plans live in the effort directory below.

- [E1.0.1-mmap-sealed-reader-spike](../../../polyglot/stories/layer2-mmap-reader-spike/efforts/E1.0.1-mmap-sealed-reader-spike/effort.md)

## Integration and closeout

Bounded spike group; run `cargo test -p protoarc-tree --features mmap-sealed --offline` including the cross-process reader/writer test, record settled `MmapSealedReader` and `roots.manifest` contracts in [followups.md](../followups.md) (`E1.F1`, `E1.F2`), rename `proposed-mmap-reader-spike/` to `E<group>/`, and write `E<group>-evaluation.md` to unblock `c-abi/c-slab-abi` and `rpc/mmap-cache-demo`.
