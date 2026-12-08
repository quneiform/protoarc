---
kind: issues
work_item: c-abi
status: draft
---

# c-abi · Follow-ups and issues

Prefix each ID with the tentative group placeholder (`E1.F1`) until the step starts and claims its group number `E<n>`. See [architecture](../../polyglot/architecture.md) and [roadmap](../../polyglot/roadmap.md).

| ID | Kind and status | Question, issue or next action | Owner or upstream issue | Affected effort and closure condition |
|---|---|---|---|---|
| E1.F1 | Decision · open (`slab-commit-abi`) | Confirm `pa_slab_alloc` / `pa_slab_resize` / `pa_slab_free` arena table layout inside writable staging slabs and `pa_slab_commit` / `pa_slab_commit_profiled` payload mode contracts (raw leaf `bytes`/`string` vs protobuf wire canonicalization + poisoning + `chmod 0444` / `O_RDONLY` seal). | `architecture-reviewer` | Gates `c-abi/E1.0.1` (`proposed-c-slab-abi/plan.md`); closed when `protoarc_c.h` v3 signatures and poisoning invariants are settled. |
| E1.F2 | Issue · open | `crates/protoarc-c/src/lib.rs` (`lines 279-286, 421-423, 572-573, 824, 1136-1154`) calls `hash_arg` (hardcoded `TreeHash::sha256`) before `desc_arg` (rejects non-`SHA256`), and `protoarc_view_get_bytes` returns `PROTOARC_ERR_NOT_CONTIGUOUS` without a chunk-copy fallback or field/list/map cursor helpers. | `implementer` | Closed by `c-abi/E1.0.1` decoding `desc_arg` first, enabling `PROTOARC_ALGORITHM_BLAKE3 = 2u` and `PARC3` profiles, and adding `protoarc_view_read_bytes_into` + cursor iterators. |

Retain resolved rows with their outcome and verification link when `c-slab-abi` lands.
