---
kind: assessment
work_item: c-abi
effort: E1.0.1-c-profile-and-slab-alloc-commit
---

# c-abi · C-ABI v3 profiles, pa_slab_alloc/commit c14n, and pa_sealed_reader · Assessment

Assessed against `crates/protoarc-c/include/protoarc_c.h`, `crates/protoarc-c/src/lib.rs`, `crates/protoarc-tree/src/chunk_view.rs`, and `crates/protoarc-tree/src/sealed.rs` at commit `845f1e6`.

| Question | Assessment |
|---|---|
| Architectural fit | `protoarc-c` already isolates unsafe FFI under `catch_unwind` guards and enforces strict C11 via `protoarc-c-abi-test` (`cc = 1`). Extending `TreeDesc` handling, adding `mmap-sealed` as an optional Cargo feature, and wrapping `MmapSealedReader` + `SlabBuilder` fit the existing crate boundary cleanly. |
| Major friction or mismatch | (1) `crates/protoarc-c/src/lib.rs:279-286` hardcodes `TreeHash::sha256` and runs before `desc_arg` (`lib.rs:421-423`), and `protoarc_view_open` (`lib.rs:578`) delegates to `ColdView::open` (`crates/protoarc-tree/src/chunk_view.rs:350-352, 358, 398, 407`), which also rejects non-`SHA256` algorithms and hardcodes `&SHA256`, blocking `BLAKE3` and `PARC3`. (2) `protoarc-c` currently depends only on `protoarc-tree` (which has zero `buffa` dependency), whereas `pa_slab_set_schema` wire canonicalization needs `protoarc-wire` (descriptor-guided c14n) or `protoarc-c` optionally depending on `protoarc-wire` / `buffa-descriptor`. (3) `pa_slab_commit` needs an explicit staging arena table for multi-alloc `Zig` `Allocator` calls and poisoning state before `chmod 0444` seal. |
| Impact and options | Impacts `c-abi/E1.F1`, `c-abi/E1.F2`, and all downstream bridges (`zig-bridge`, `cpp-bridge`, `ts-ffi-spike`, `ts-bridge`). Option A: add `protoarc-wire` (already in workspace `Cargo.lock`) as a dependency of `protoarc-c` so `pa_slab_commit` reuses `protoarc-wire`'s canonical wire decoder/encoder directly. Option B: reimplement protobuf wire c14n inside `protoarc-c`. Option A avoids duplicate wire logic and guarantees `TreeHash` parity with Rust. |
| Decision and validation | Parameterize `ColdView` (`crates/protoarc-tree/src/chunk_view.rs`) via `builtin_hasher(desc.algorithm)` (`Sha256Alg`/`Blake3Alg` in `crates/protoarc-tree/src/profile.rs`) alongside `protoarc-c`'s `desc_arg`/`hash_arg` reordering, adopt Option A (`protoarc-wire` workspace dep in `protoarc-c` for `pa_slab_set_schema` c14n), and settle exact `pa_slab_*` signatures in `c-abi/E1.F1`. Validated by `protoarc-tree` and `protoarc-c-abi-test` (`-std=c11 -Wall -Wextra -Werror -pedantic`) comparing `BLAKE3` views and committed slab `TreeHash` against Rust `protoarc-wire`. |
| Planning consequence | Proceed after `mmap-reader-spike` (`tree/mmap-reader-spike`) settles `MmapSealedReader` and `roots.manifest`; include `crates/protoarc-tree/src/chunk_view.rs` in `c-slab-abi`'s write scope and keep `slab-commit-abi` open gate in [follow-ups](../../../../../work-items/c-abi/followups.md). |
