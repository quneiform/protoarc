---
kind: effort
work_item: c-abi
status: draft
id: E1.0.1-c-profile-and-slab-alloc-commit
name: "C-ABI v3 profiles, pa_slab_alloc/commit c14n, and pa_sealed_reader"
acceptance: [E1.A1, E1.A2, E1.A3]
invest:
  small: "Single landing scoped to crates/protoarc-c/** (Cargo.toml, include/protoarc_c.h, src/**, abi-test/**) plus parameterizing ColdView hashing in crates/protoarc-tree/src/chunk_view.rs."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-c/include/protoarc_c.h
  - crates/protoarc-tree/src/chunk_view.rs
  - protoarc-c
competes_with: ""
retroactive: false
---

# c-abi · C-ABI v3 profiles, pa_slab_alloc/commit c14n, and pa_sealed_reader · Effort

**Owner:** `implementer`. Consumer, criteria, and the rest of the INVEST draft live in [the story](../../story.md) ([methodology](../../../../../README.md)). Open questions and defects are tracked in [follow-ups](../../../../../work-items/c-abi/followups.md); execution order lives in [the proposed plan](../../../../../work-items/c-abi/proposed-c-slab-abi/plan.md). Companion files: [brief](brief.md) and [assessment](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| Advance `protoarc_c.h` to `PROTOARC_C_ABI_VERSION = 3u`, fix `desc_arg` vs `hash_arg` order and parameterize `ColdView` (`crates/protoarc-tree/src/chunk_view.rs`) via `builtin_hasher` for `BLAKE3` + `PARC3`, implement `pa_slab_*` staging/c14n/seal + `pa_sealed_reader_*` (`mmap-sealed`) + `protoarc_view_read_bytes_into` & cursors | `implementer` | 3–5 days; assumes `mmap-reader-spike` has settled `MmapSealedReader` and `roots.manifest` format in `protoarc-tree` |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `crates/protoarc-c/abi-test/c/**`, `cargo test --offline` | Run `cargo test -p protoarc-tree -p protoarc-c -p protoarc-c-abi-test --offline` executing strict C11 (`-std=c11 -Wall -Wextra -Werror -pedantic`) tests encoding `BLAKE3` descriptors and `PARC3` profiles, opening `ProtoarcView` (`ColdView::open` via `builtin_hasher`), and calling `protoarc_fork`. | `protoarc_abi_version() == 3u`; `ColdView` and `BLAKE3`/`PARC3` views/forks return `PROTOARC_OK` with digests matching Rust `protoarc-rule`/`protoarc-tree`; mismatched mode/algorithm returns `PROTOARC_ERR_BAD_DESC`. |
| E1.A2 | `ProtoarcSlabCtx` leaf (`bytes`/`string`) and protobuf wire payloads (`mcp_v1.ToolResult`) | Execute C11 staging tests exercising `pa_slab_alloc`, `pa_slab_resize`, `pa_slab_free`, `pa_slab_commit`, invalid UTF-8 / non-canonical wire commit rejection, `pa_slab_reset`, and `mprotect(..., PROT_WRITE)` on sealed pages. | Valid commit returns `PROTOARC_OK` + 32-byte root hash, seals slab `0444` / `PROT_READ` (`mprotect(PROT_WRITE)` fails with `EACCES`), and invalid input leaves slab index unchanged while poisoning `ctx` until `pa_slab_reset`. |
| E1.A3 | `--features mmap-sealed`, separate writer (`MmapSealedStore`) + `roots.manifest` + multi-leaf chunked bytes (> `chunk_size`) | Run `cargo test -p protoarc-c -p protoarc-c-abi-test --features mmap-sealed --offline` opening `pa_sealed_reader_open`, refreshing after a writer seal, reading slices, and reading multi-leaf values. | `pa_sealed_reader_refresh` discovers newly sealed slabs without unmapping earlier pointers; `protoarc_view_get_bytes` returns `PROTOARC_ERR_NOT_CONTIGUOUS` on multi-leaf values and `protoarc_view_read_bytes_into` copies exact logical bytes. |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| *(Not yet started)* | — | — |
