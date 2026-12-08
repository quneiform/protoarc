---
kind: brief
work_item: c-abi
effort: E1.0.1-c-profile-and-slab-alloc-commit
---

# c-abi · C-ABI v3 profiles, pa_slab_alloc/commit c14n, and pa_sealed_reader · Brief

Read [architecture](../../../../architecture.md) §5.1, [effort](effort.md), and [assessment](assessment.md). Task order and `write_scope` are in [the proposed plan](../../../../../work-items/c-abi/proposed-c-slab-abi/plan.md).

**Agent brief:** Starting from `crates/protoarc-c/` (`PROTOARC_C_ABI_VERSION = 2u` in `include/protoarc_c.h`), advance `protoarc-c` to ABI v3 across `crates/protoarc-c/**` and `crates/protoarc-tree/src/chunk_view.rs`. First decode `desc_arg` before `hash_arg` (`crates/protoarc-c/src/lib.rs:279-286, 421-423, 572-573, 824, 1136-1154`) and parameterize `ColdView` (`crates/protoarc-tree/src/chunk_view.rs:350-352, 358, 398, 407` and sibling `&SHA256` verification sites) using `builtin_hasher(desc.algorithm)` (`Sha256Alg`/`Blake3Alg` from `crates/protoarc-tree/src/profile.rs`) so `protoarc_view_open` supports `PROTOARC_ALGORITHM_BLAKE3 = 2u` and `PARC3` `ProtoArcProfile` encode/decode. Next add `pa_slab_ctx_*`, `pa_slab_alloc`/`resize`/`free`, leaf/wire staging mode setters, `pa_slab_commit`/`pa_slab_commit_profiled` (canonicalizing protobuf wire payloads, poisoning failed contexts until `pa_slab_reset`, and sealing slabs `0444` + `O_RDONLY` + `PROT_READ`), `protoarc_view_read_bytes_into` + cursor iterators, and `pa_sealed_reader_*` gated behind a new `mmap-sealed` Cargo feature. Honor `protoarc-c`'s `#![deny(unsafe_op_in_unsafe_fn)]`, `catch_unwind` panic guards, strict C11 header checks (`-std=c11 -Wall -Wextra -Werror -pedantic`), and the Rust Core Sealed-Build Zero-Leakage Invariant (`cargo test --offline` with zero polyglot tool dependencies).

**Handoff:** Passing `cargo test -p protoarc-tree -p protoarc-c -p protoarc-c-abi-test --offline` (default and `--features mmap-sealed`), exporting `libprotoarc_c.{a,dylib,so}` and `include/protoarc_c.h` (`PROTOARC_C_ABI_VERSION == 3u`) consumed by `polyglot-codegen`, `zig-bridge`, `cpp-bridge`, `ts-ffi-spike`, and `ts-bridge`.
