# ProtoArc 0.8 Developer Guide

ProtoArc 0.8.0 completes end-to-end sub-value byte-range mutations and cold hydration, unifies generated Merkle wrappers with structural sharing and Radix-16 projection parity, promotes the ArcStar DER and C-layout crates to top-level workspace crates, introduces declarative cut-bound derived secondary indexes (option 50403 and the `protoarc.cut.v1` commitment), and adds a cross-worker shared block pool with O(1) provider branching.

---

## 1. Cold Sub-Value Byte Ranges and no-std Update Witnesses

In 0.7, byte ranges supported proof generation and mask algebra, while runtime reads and patches still required hydrating the entire leaf blob. In 0.8.0, sub-value reads, PatchTree overwrites, and update witnesses operate directly against cold chunked bytes and string trees in O(depth + log N + touched chunks) block reads.

- **Sub-slice reads without whole-leaf hydration.** Call `get_bytes_slice` on hot trees or `get_bytes_slice_hydrating` and `get_bytes_len_hydrating` on cold trees. Cold reads fetch only the ancestor spine, chunk-root header, and overlapping 4 KiB chunks, leaving untouched chunks cold.
- **Cold sub-chunk patching.** Call `fork_patch_hydrating` or `fork_patch_with_inverse_hydrating` to apply fixed-width byte overwrites directly over dehydrated bytes or string trees, writing only the dirty chunk spine while preserving untouched chunk hashes. In protoarc-view, `ColdInTree` and `put_patch_hydrating` expose the same cold-aware path for RLP, SSZ, JSON, Celestia, DER, and C-layout views.
- **no-std update witnesses.** Call `witness_byte_range_overwrite` (or its hydrating variant) to emit a `FieldByteRangeUpdateWitness`. On the verifier side, `verify_and_update_field_byte_range` validates the pre-state range proof, enforces UTF-8 integrity across chunk boundaries on string fields, recomputes only the dirty chunk spine, and returns the authenticated post-overwrite root across SHA-256, BLAKE3, and Keccak-256.

```rust
use bytes::Bytes;
use protoarc::{
    ByteRange, FieldPath, MemStore, PatchTree, PathStep, ProtoArc, RedactionMode,
    verify_and_update_field_byte_range,
};

let store = MemStore::new();
let committed_root = arc.dehydrate(&store)?;
let cold = ProtoArc::from_cold(committed_root, &store, RedactionMode::None)?;

// 1. Read bytes [4096..4128) from field 2 without hydrating untouched 4 KiB chunks.
let slice_path = FieldPath::new(vec![
    PathStep::field(2).with_byte_range(ByteRange::bounded(4096, 4128)),
]);
let sub = cold.get_bytes_slice_hydrating(&slice_path, &store)?.unwrap();

// 2. Build and verify a no-std sub-chunk overwrite witness directly from cold storage.
let val_path = FieldPath::fields(&[2]);
let witness = cold.witness_byte_range_overwrite_hydrating(
    &val_path,
    4096,
    Bytes::from_static(&[0xEE; 32]),
    &store,
)?;
let expected_new_root =
    verify_and_update_field_byte_range(committed_root, &witness, RedactionMode::None)?;

// 3. Apply the matching PatchTree over cold storage and confirm root parity.
let mut patch = PatchTree::new();
patch.insert_byte_overwrite(val_path, 4096, Bytes::from_static(&[0xEE; 32]))?;
let forked = cold.fork_patch_hydrating(&patch, &store)?;
assert_eq!(forked.tree_hash(), expected_new_root);
```

---

## 2. Unified Codegen Structural Sharing and Radix-16 Select Parity

Generated Merkle wrappers in protoarc-codegen 0.8.0 now share substructure all the way down to sub-messages, Radix-16 maps, and chunked byte leaves:

- **Sub-record structural sharing.** Unchanged nested sub-messages reuse their Arc-backed tree nodes, maps reuse Radix-16 Merkle maps, byte fields preserve buffer pointers, and large bytes or string fields (over 256 bytes) carry forward cached 4 KiB leaf digests across forks.
- **Complete incremental patching.** Incremental updates via `patch_cached_arc` cover scalar set/clear, recursive nested sub-message deltas, Radix-16 map patches, repeated field patches, oneof transitions, and unknown fields without flattening untouched subtrees.
- **Zero-wire conversion and typed editors.** Reconstruct any generated Merkle wrapper directly from an existing tree with `from_arc` (zero wire encode/decode), and edit nested fields in place through generated `edit_sub_*`, `edit_map_*`, and `edit_vec_*` helpers alongside `apply_patch_tree`, `select_arc`, `region_hash`, and `witness_byte_range_overwrite`.
- **Radix-16 projection parity.** In protoarc-tree, `select`, `drop`, `apply`, and `select_hydrating` natively handle Radix-16 Merkle maps, preserving the map scheme and hydrating only the O(k log_16 N) requested key paths on cold projections.

---

## 3. First-Class ArcStar Crates

The descriptor-driven stack for non-protobuf binary formats has graduated from internal experiments to top-level workspace crates (also exposed on the root protoarc crate behind optional features `arcstar`, `der`, and `layout`):

| Crate | Purpose |
|---|---|
| protoarc-arcstar | Protobuf field and message options (50871 and 50872), lowering descriptors, canonical schema and lowering roots (interoperating with options 50401, 50402, and 50403), and bidirectional conversion between ArcStar range proofs and no-std byte-range proofs. |
| protoarc-der | Strict ASN.1 DER decoder and canonical encoder with traced byte spans for X.509 and PKIX selective disclosure. |
| protoarc-layout | C structure and page-table layout decoder under target ABIs or explicit bit offsets, composable with Radix-16 4 KiB page maps for sub-page proofs. |

See the [ArcStar Specification](arcstar-spec.md) for canonicality and lowering rules.

---

## 4. Declarative Cut-Bound Derived Indexes

Schema authors can declare secondary indexes directly on map or repeated message fields using option 50403 from [proto/protoarc/derived_index.proto](../proto/protoarc/derived_index.proto):

```protobuf
edition = "2023";
package example.ehr;

import "protoarc/path.proto";
import "protoarc/derived_index.proto";

message MedicationOrder {
  string dmd_code = 1;
  uint64 start_day = 2;
  uint64 end_day = 3;
}

message PatientRecord {
  string confidential_note = 1 [(protoarc.sieve) = { use_classes: ["restricted"] }];
  map<string, MedicationOrder> medications = 2 [
    (protoarc.sieve) = { use_classes: ["clinical"] },
    (protoarc.derived_index) = {
      index_name: "meds_washout_by_dmd"
      kind: WINDOWED_INTERVAL_SET
      key_field_number: 1
      start_ordinal_field_number: 2
      end_ordinal_field_number: 3
      source_plane: "clinical"
    }
  ];
}
```

- **Schema extraction.** Call `extract_derived_index_specs` in protoarc-wire to collect deterministic specs for cumulative counts, windowed interval sets, and concept-group rollups.
- **Incremental cut maintenance.** `CommittedDerivedIndex` builds and updates a canonical Radix-16 index directory across cuts via `apply_state_transition` (or multi-algorithm `apply_state_transition_with` in 0.9.2). It diffs only touched collection branches in O(|delta| log_16 N) time using `MerkleMap::try_diff_entries`, prunes zero-count concept keys so absence stays O(log_16 C), accurately un-coalesces overlapping intervals when entries are deleted, and returns sparse state and index update witnesses.
- **no-std verification and zero-serde Cut transitions.** `CutCommitment` binds the cut sequence, primary state root, derived index root, and schema digest under domain tag `protoarc.cut.v1`. The no-std rule crate verifies threshold count inclusion (`verify_cut_indexed_inclusion`), matched absence (`verify_cut_indexed_absence`), windowed washout (`verify_cut_windowed_washout`, opening only a 16- or 32-byte bracketing slice when interval histories are chunked), and cut-to-cut transitions (`verify_cut_derived_index_transition_sha256`). In 0.9.2, `ProtoArc::build_transition_witness`, `CommittedDerivedIndex::build_transition_witness`, `CutTransitionWitness`, `CutTransitionJournal`, and `verify_cut_transition_wire_with_rule` generalize cut transitions across SHA-256, BLAKE3, and Keccak-256 with zero serde in zkVM guests and WebAssembly (see [examples/zk-transition](../examples/zk-transition/README.md)).
- **Authorized delivery bridge.** Call `into_cut_bound_index` to wrap the derived index directory into a plane-authorized `CutBoundDerivedIndex` for use-class delivery checks and PCD1 cold serialization.

---

## 5. Cross-Worker Shared Block Pool and Branching

For parallel speculative execution across worker threads (such as concurrent ABCI or EVM block workers):

- Create a pooled in-memory provider with `MemProvider::new_pooled`, which pairs the provider with a 64-shard content-addressed `SharedBlockPool`.
- Fork workers in O(1) via `branch_head`, sharing committed blocks, explicit edges, published manifests, and the shared pool attachment through persistent map roots.
- When one worker computes and persists a new subtree (`dehydrate_pooled` or a write transaction commit), its encoded blocks are interned once in the shared pool. Sibling workers can link those closures in O(|delta|) via `import_pooled_closure` or short-circuit them automatically during `dehydrate_pooled` without re-encoding blocks or duplicating heap buffers.
- Manifests, active snapshot holds, and `reclaim_unreachable` passes stay strictly isolated per worker. Call `sweep_retained` on the pool to reclaim blocks no longer retained by any active worker.
