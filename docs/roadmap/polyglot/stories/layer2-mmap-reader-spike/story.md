---
kind: story
work_item: tree
id: layer2-mmap-reader-spike
name: "Spike: cross-process MmapSealedReader and atomic roots.manifest protocol"
consumer: downstream-crate
acceptance: [E1.A1, E1.A2]
invest:
  independent: "Depends only on existing protoarc-tree (crates/protoarc-tree/src/sealed.rs under feature mmap-sealed) and protoarc-rule (ProtoArcProfile PARC3, TreeHash); no upstream dependencies."
  negotiable: "Whether roots.manifest uses a compact binary record or framed header, and whether readers poll mtime/seq or use OS directory notifications."
  valuable: "Downstream crates (protoarc-c pa_sealed_reader_* and protoarc-rpc mmap-cache-demo) receive a verified cross-process read-only mmap contract resolving LOCK_EX exclusion, unindexed .bin deletion, and Linux Memfd visibility."
  estimable: "Time-bounded 1-2 day spike in crates/protoarc-tree/src/sealed.rs validating concurrent writer + independent reader process mapping on macOS (SlabBacking::File) and Linux (persisted 0444 .bin alongside SlabBacking::Memfd)."
  testable: "Multi-process prototype test under cargo test -p protoarc-tree --features mmap-sealed --offline spawns an MmapSealedStore writer and an independent reader process mapping the same 0444 slab pages without LOCK_EX or cleanup conflicts."
competes_with: ""
retroactive: false
---

# Polyglot · Spike: Cross-Process `MmapSealedReader` & `roots.manifest` · Story

This is a dedicated spike story preceding `c-slab-abi` (`pa_sealed_reader_*`) and [layer2-mmap-cache-demo](../layer2-mmap-cache-demo/story.md). Its primary deliverable is a recorded architectural finding and validated reader/manifest contract. See [the methodology README](../../../README.md) and [the polyglot roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | Recorded design finding resolves all three `crates/protoarc-tree/src/sealed.rs` multi-process blockers (`LOCK_EX` at line 302, `load()` deleting `.bin`/`.idx.tmp` at lines 756–770, and mapping persisted `0444` `slabs/<id>.bin` files when Linux writer uses `SlabBacking::Memfd`) and specifies `MmapSealedReader::open` / `refresh` without unmapping live `Arc<SlabPin>` slices. |
| E1.A2 | Prototype validation proves a live `MmapSealedStore` writer and a separate OS reader process concurrently share `PROT_READ` pages across slab seals, verify `mprotect(PROT_WRITE) == EACCES` in the reader process, never delete active uncommitted `.bin` files, and discover newly published `(seq, ProtoArcProfile PARC3, TreeHash[])` entries via atomic `roots.manifest` rename. |

## Efforts

- [E1.0.1-mmap-sealed-reader-spike](efforts/E1.0.1-mmap-sealed-reader-spike/effort.md)
