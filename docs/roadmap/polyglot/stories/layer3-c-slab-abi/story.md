---
kind: story
work_item: c-abi
id: layer3-c-slab-abi
name: "C-ABI v3 profiles, slab staging/commit, and multi-process sealed reader"
consumer: binding-author
acceptance: [E1.A1, E1.A2, E1.A3]
invest:
  independent: "Depends only on mmap-reader-spike settling MmapSealedReader and roots.manifest; protoarc-c already ships ABI v2 and protoarc-c-abi-test."
  negotiable: "Whether pa_slab_ctx_new accepts an optional store directory handle or uses an explicit seal-to-dir function remains negotiable until slab-commit-abi settles."
  valuable: "Binding authors in Zig, C++, and TypeScript can use BLAKE3/PARC3 profiles, stage payloads directly in writable slabs with canonicalized sealing, and read shared cross-process mmap slabs."
  estimable: "One medium landing across crates/protoarc-c/** and crates/protoarc-tree/src/chunk_view.rs assuming protoarc-tree's MmapSealedReader API is finalized by mmap-reader-spike."
  testable: "Strict C11 (-std=c11 -Wall -Wextra -Werror -pedantic) tests in protoarc-c-abi-test under both default features and --features mmap-sealed."
competes_with: ""
retroactive: false
---

# polyglot · C-ABI v3 profiles, slab staging/commit, and multi-process sealed reader · Story

**Owner:** `binding-author` / `implementer`. The consumer and INVEST draft (except Small) live in frontmatter per [the methodology README](../../../README.md); Small is answered in [the effort](efforts/E1.0.1-c-profile-and-slab-alloc-commit/effort.md). See [architecture](../../architecture.md) §5.1 and [roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | A C11 caller encodes a `PARC3` `ProtoArcProfile` with `PROTOARC_ALGORITHM_SHA256` or `PROTOARC_ALGORITHM_BLAKE3`, opens a `ProtoarcView` (backed by parameterized `ColdView` hashing in `protoarc-tree`), forks via `protoarc_fork`, and receives matching 32-byte digests without hitting `PROTOARC_ERR_BAD_DESC`. |
| E1.A2 | A C11 caller allocates, resizes, and frees staging slices via `pa_slab_alloc` / `pa_slab_resize` / `pa_slab_free`, commits leaf or protobuf wire payloads via `pa_slab_commit` (verifying `0444` / `PROT_READ` sealing on success), and observes rollback poisoning on invalid UTF-8 or non-canonical wire input until `pa_slab_reset`. |
| E1.A3 | An independent OS process opens a `MmapSealedStore` directory read-only via `pa_sealed_reader_open` / `pa_sealed_reader_refresh`, borrows zero-copy `ProtoarcSlice` pointers from `pa_sealed_reader_chunk_reader`, and copies multi-leaf `PROTOARC_ERR_NOT_CONTIGUOUS` values via `protoarc_view_read_bytes_into`. |

## Efforts

- [E1.0.1-c-profile-and-slab-alloc-commit](efforts/E1.0.1-c-profile-and-slab-alloc-commit/effort.md)
