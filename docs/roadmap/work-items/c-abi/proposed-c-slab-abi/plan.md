---
kind: plan
work_item: c-abi
status: draft
tasks:
  - id: E1.0.1-c-profile-and-slab-alloc-commit
    depends_on: []
    gate: "tree/mmap-reader-spike, slab-commit-abi"
    write_scope:
      - "crates/protoarc-tree/src/chunk_view.rs"
      - "crates/protoarc-c/Cargo.toml"
      - "crates/protoarc-c/include/protoarc_c.h"
      - "crates/protoarc-c/src/**"
      - "crates/protoarc-c/abi-test/Cargo.toml"
      - "crates/protoarc-c/abi-test/build.rs"
      - "crates/protoarc-c/abi-test/c/**"
      - "crates/protoarc-c/abi-test/src/**"
competes_with: ""
---

# c-abi · Proposed Execution Plan (`c-slab-abi`)

Read [architecture](../../../polyglot/architecture.md) §5.1 and [follow-ups](../followups.md). This proposed plan maps 1-to-1 to the `c-slab-abi` step in [roadmap](../../../polyglot/roadmap.md); when started, this directory moves to `E<group>/plan.md` and `E1.*` placeholders rename to `E<group>.*`.

- [E1.0.1-c-profile-and-slab-alloc-commit](../../../polyglot/stories/layer3-c-slab-abi/efforts/E1.0.1-c-profile-and-slab-alloc-commit/effort.md)

## Task Order & ABI Boundaries

1. **Prerequisite gate:** `tree/mmap-reader-spike` settles `MmapSealedReader` and `roots.manifest` publication semantics so `pa_sealed_reader_*` wraps a finalized read-only reader API.
2. **ABI v3 header & `Cargo.toml` feature:** Advance `PROTOARC_C_ABI_VERSION` to `3u` in `crates/protoarc-c/include/protoarc_c.h`, preserve existing ABI v2 `ProtoarcPathStep` 64-byte `_Static_assert` invariants, and add `mmap-sealed = ["protoarc-tree/mmap-sealed"]` to `crates/protoarc-c/Cargo.toml`.
3. **Algorithm & profile unlock (`ColdView` + `protoarc-c`):** Parameterize `ColdView` in `crates/protoarc-tree/src/chunk_view.rs` (`lines 350-352, 358, 398, 407` and sibling verification methods) with `builtin_hasher(desc.algorithm)` (`Sha256Alg` / `Blake3Alg`), reorder `desc_arg` before `hash_arg` in `crates/protoarc-c/src/lib.rs`, parameterize `hash_arg` and `HasherAlg` dispatch for `PROTOARC_ALGORITHM_BLAKE3 = 2u`, and add `protoarc_profile_encode` / `protoarc_profile_decode` (`PARC3` v1).
4. **Staging slab & sealed reader:** Implement `pa_slab_ctx_new`/`free`/`reset`, `pa_slab_alloc`/`resize`/`free`, leaf/wire staging mode setters, `pa_slab_commit`/`pa_slab_commit_profiled` with canonicalization (`c14n`), rollback poisoning, and `chmod 0444` + `O_RDONLY` `PROT_READ` sealing, plus `pa_sealed_reader_*` under `mmap-sealed` and `protoarc_view_read_bytes_into` + cursor iterators.

## Integration and closeout

Single-landing effort across `crates/protoarc-c/**` and `crates/protoarc-tree/src/chunk_view.rs`. Verify strict C11 compilation (`-std=c11 -Wall -Wextra -Werror -pedantic`) with both default features and `--features mmap-sealed`, record evidence in `effort.md`, write `E<group>-evaluation.md`, and update [follow-ups](../followups.md).
