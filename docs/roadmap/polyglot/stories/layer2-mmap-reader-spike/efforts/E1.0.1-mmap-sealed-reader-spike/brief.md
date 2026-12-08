---
kind: brief
work_item: tree
effort: E1.0.1-mmap-sealed-reader-spike
---

# tree · E1.0.1-mmap-sealed-reader-spike · Brief

Read [the technical architecture](../../../../architecture.md) (§4.2), [effort.md](effort.md), [assessment.md](assessment.md), and [followups.md](../../../../../work-items/tree/followups.md). Task order and `write_scope` live in [plan.md](../../../../../work-items/tree/proposed-mmap-reader-spike/plan.md).

**Agent brief:** Execute a bounded (<= 2 days) spike on `crates/protoarc-tree/src/sealed.rs` (`--features mmap-sealed`). Address all three verified blockers: (1) no `LOCK_EX` in `MmapSealedReader`, (2) no `load()` deletion of unindexed `.bin`/`.idx.tmp` files (`sealed.rs:756-770`), and (3) cross-process `O_RDONLY` `mmap(PROT_READ)` over persisted `0444` `slabs/<id>.bin` files (covering Linux `SlabBacking::Memfd` where writer `memfd` is unshared across PIDs). Prototype incremental `refresh()` retaining `Arc<SlabPin>` lifetimes and atomic temp-file + `fsync` + `rename` `roots.manifest` (`seq`, `PARC3` profile, `TreeHash[]`).

**Handoff:** Settle `tree/E1.F1` and `tree/E1.F2` (`mmap-manifest-protocol`) in `work-items/tree/followups.md`, unblocking `c-abi/c-slab-abi` (`pa_sealed_reader_*`) and `rpc/mmap-cache-demo`.
