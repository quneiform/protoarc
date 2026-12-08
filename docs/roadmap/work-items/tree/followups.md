---
kind: issues
work_item: tree
status: draft
---

# tree · Follow-ups and issues

Prefix each ID with the tentative group (`E1.F*`) until the step claims its group number. See [the technical architecture](../../polyglot/architecture.md) and [proposed-mmap-reader-spike/plan.md](proposed-mmap-reader-spike/plan.md).

| ID | Kind and status | Question, issue or next action | Owner or upstream issue | Affected effort and closure condition |
|---|---|---|---|---|
| E1.F1 | Issue · open | `MmapSealedStore` (`crates/protoarc-tree/src/sealed.rs:302, 756-770, 545-554`) takes `LOCK_EX`, deletes unindexed `.bin`/`.idx.tmp` in `load()`, and uses unshared Linux `memfd` in-process; design `MmapSealedReader` (read-only `O_RDONLY` `mmap(PROT_READ)` over `0444` `slabs/<id>.bin`, no `LOCK_EX`, no directory cleanup, incremental `refresh()` preserving `Arc<SlabPin>` lifetimes). | implementer | `E1.0.1-mmap-sealed-reader-spike` (unblocks `c-abi/c-slab-abi`); closed when spike validates concurrent writer + reader process reads. |
| E1.F2 | Decision · open | Settle `mmap-manifest-protocol`: define exact binary/framed schema and atomic update sequence (`roots.manifest.tmp` + `fsync` + `rename` + dir `fsync`) carrying `(seq, ProtoArcProfile PARC3, TreeHash[])` for cross-process root discovery. | implementer | `E1.0.1-mmap-sealed-reader-spike` (unblocks `rpc/mmap-cache-demo`); closed when writer/reader subprocess test verifies atomic root discovery. |
