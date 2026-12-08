---
kind: assessment
work_item: tree
effort: E1.0.1-mmap-sealed-reader-spike
---

# tree · E1.0.1-mmap-sealed-reader-spike · Assessment

Assessed from [effort.md](effort.md) before scheduling in [plan.md](../../../../../work-items/tree/proposed-mmap-reader-spike/plan.md).

| Question | Assessment |
|---|---|
| Architectural fit | `MmapSealedStore` (`crates/protoarc-tree/src/sealed.rs`) already persists `0444` `slabs/<id>.bin` and atomically renames `slabs/<id>.idx` (`PASI` v1) via `.idx.tmp` + `fsync` + `rename` (`sealed.rs:686-696`), providing the exact immutable commit point a read-only `MmapSealedReader` needs. |
| Major friction or mismatch | Three verified codebase conflicts block multi-process sharing today: (1) `sealed.rs:302` calls `flock(LOCK_EX | LOCK_NB)`; (2) `sealed.rs:756-770` deletes unindexed `.bin`/`.idx.tmp` files during `load()`; (3) Linux default `SlabBacking::Memfd` (`sealed.rs:135-138`) maps `/proc/self/fd/<fd>`, which another OS process cannot open, even though `0444` `.bin` is persisted (`sealed.rs:545-554`). |
| Impact and options | Both `c-slab-abi` (`pa_sealed_reader_*`) and `mmap-cache-demo` depend on `MmapSealedReader` and `roots.manifest`. Also, `MmapSealedReader` must handle `slabs/` containing an active writer's `.bin` or `.idx.tmp` gracefully instead of failing with `UnexpectedFile` or deleting it. |
| Decision and validation | Run the bounded spike to prove multi-process `MmapSealedReader` (`O_RDONLY` `mmap(PROT_READ)` of committed `.bin` files + atomic `roots.manifest`) and verify `mprotect(PROT_WRITE) == EACCES` across OS PIDs under `cargo test -p protoarc-tree --features mmap-sealed --offline`. |
| Planning consequence | Ordered ahead of `c-slab-abi` in `roadmap.md`; runs in parallel with `yaml-toml-codecs` and `cel-match-spike`. Settles `tree/E1.F1` and `tree/E1.F2`. |
