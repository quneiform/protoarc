---
kind: effort
work_item: tree
status: draft
id: E1.0.1-mmap-sealed-reader-spike
name: "Validate cross-process MmapSealedReader and roots.manifest publication"
acceptance: [E1.A1, E1.A2]
spike:
  question: "How should MmapSealedReader discover and map sealed slabs and published roots across separate OS processes on macOS and Linux without LOCK_EX exclusion, load() cleanup races, or unshared Linux memfd descriptors?"
  risk: "MmapSealedStore::open_with acquires LOCK_EX (sealed.rs:302), load() deletes unindexed .bin/.idx.tmp files (sealed.rs:756-770), and Linux SlabBacking::Memfd opens /proc/self/fd/<fd> inside the writer while persisting 0444 slabs/<id>.bin (sealed.rs:545-554); getting reader refresh or manifest ordering wrong causes EACCES, SIGBUS, or stale reads in c-slab-abi and mmap-cache-demo."
  signal: "If O_RDONLY mmap(PROT_READ) over persisted 0444 slabs/<id>.bin paired with incremental slabs/<id>.idx (PASI v1) scans and atomic temp+fsync+rename roots.manifest passes concurrent writer/reader stress without SIGBUS, EACCES, or unmapping live SlabPins, adopt MmapSealedReader as specified; if SlabBacking::Memfd shows partial .bin visibility before .idx rename, require SlabBacking::File or explicit sync ordering before .idx rename."
  bound: "2 days (bounded prototype in crates/protoarc-tree under feature mmap-sealed); stop once concurrent writer+reader stress test and manifest spec settle tree/E1.F1 and tree/E1.F2."
  decision: "Record MmapSealedReader API + roots.manifest binary format in docs/roadmap/work-items/tree/followups.md (E1.F1, E1.F2), unblocking c-slab-abi (pa_sealed_reader_*) and mmap-cache-demo."
  keep: "Keep the recorded protocol specification in followups.md and assessment.md; keep MmapSealedReader prototype code in crates/protoarc-tree only if clean enough to harden for c-slab-abi."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-tree/src/sealed.rs
competes_with: ""
retroactive: false
---

# tree · E1.0.1-mmap-sealed-reader-spike · Effort

This is a bounded **spike** effort. The consumer, acceptance criteria, and remaining INVEST fields are in [story.md](../../story.md). Track `tree/E1.F1` and `tree/E1.F2` (`mmap-manifest-protocol`) in [followups.md](../../../../../work-items/tree/followups.md). See [brief.md](brief.md) and [assessment.md](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| Cross-process `MmapSealedReader` validation + `roots.manifest` atomic publication spec settling `tree/E1.F1` and `tree/E1.F2` | implementer | <= 2 days; runs under `cargo test -p protoarc-tree --features mmap-sealed --offline` |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `crates/protoarc-tree/src/sealed.rs` inspected against macOS (`SlabBacking::File`) and Linux (`SlabBacking::Memfd` persisted `0444` `.bin`) | Document and exercise `MmapSealedReader::open` (no `flock(LOCK_EX)`, no `fs::remove_file` cleanup) + `refresh()` scanning `slabs/<id>.idx` (`PASI` v1) only after atomic rename and mapping `0444` `slabs/<id>.bin` via `O_RDONLY` `mmap(PROT_READ)` | Opening `MmapSealedReader` while `MmapSealedStore` holds `LOCK_EX` succeeds; uncommitted `.bin`/`.idx.tmp` files in `slabs/` are ignored by reader; existing `Arc<SlabPin>` slices stay valid across `refresh()` |
| E1.A2 | Subprocess test harness spawning writer (`MmapSealedStore`) + separate reader child process sharing one temporary slab directory | Run `cargo test -p protoarc-tree --features mmap-sealed --offline -- sealed_reader_multiprocess` while writer commits chunks, seals slabs, writes uncommitted active `.bin`, and atomically renames `roots.manifest` (`seq`, `PARC3` profile, `TreeHash[]`) | Reader discovers new `seq` and hashes via `roots.manifest`, maps `PROT_READ` slabs, verifies `libc::mprotect(..., PROT_WRITE) == -1` (`EACCES`), and reads identical chunk bytes with zero `SIGBUS` or missing chunks |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| Pending (`proposed`) | Unrecorded | Pending spike execution |
