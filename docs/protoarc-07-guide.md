# ProtoArc 0.7 Guide: Byte Ranges, Radix16 Proofs, `FunctorDemand` & Vectorized Masked Maps

ProtoArc 0.7 extends the 0.6 Mask Algebra and commitment layer down into sub-byte regions, promoted `Radix16V1` map proofs, demand-driven side-by-side derivations, and shape-preserving vectorized batch maps over fixed-layout pages.

## 1. Byte Ranges in `FieldPath`, `RegionMask`, and `MaskTree<A>`

`protoarc.FieldPathElement` (`proto/protoarc/path.proto`) gains an optional terminal field `ByteRange byte_range = 13` (outside `oneof subscript`), so byte slices compose cleanly with direct `bytes`/`string` fields, repeated elements, map keys, and wildcards without breaking canonical V1–V6 wire compatibility:

- Direct field: `PathStep::byte_range(3, ByteRange::bounded(64, 128))` (`#3[bytes 64..128]`)
- Specific map page: `PathStep::key(1, 42u64).with_byte_range(ByteRange::bounded(64, 128))` (`#1[42u][bytes 64..128]`)
- Fixed-layout column across all pages: `PathStep::wildcard(1).with_byte_range(ByteRange::bounded(64, 128))` (`#1[*][bytes 64..128]`)
- Open-ended length-change region: `ByteRange::from(4096)` (`[bytes 4096..]`)

`MaskNode<A>` stores sorted, disjoint, coalesced `byte_ranges: Vec<(ByteRange, A)>` (serialized at field 3 of `protoarc.MaskTreeNode` in `CommittedMaskTree`). All `RegionMask` and `MaskTree` operations (`union`, `intersect`, `difference`, `is_subset`, `effective_at`, `support_region`, `add_region`, `meet`, `leq`, and Möbius `-1` exclusions such as `pages[*][bytes 64..128] \ pages[7][bytes 64..128]`) evaluate byte intervals exactly with zero schema enumeration.

## 2. Cryptographic Byte-Range Proofs & `Radix16V1` `FieldProof`

`protoarc-rule` (`#![no_std]` + `alloc`) and `protoarc-tree` provide end-to-end verification under SHA-256, BLAKE3, and Keccak-256:

- **Promoted `Radix16V1` maps inside `FieldProof` & `MapFieldAbsenceProof`:** `CollectionSiblings::MapCollection(KeyedMapPath)` and `MapFieldAbsenceProof::MapCollectionAbsent` prove inclusion, absence, and nested child messages inside promoted `MerkleMap` fields in `O(log_16 N)` directly against the enclosing `ProtoArc` root.
- **`ByteRangeProof` & `FieldByteRangeProof`:** `ProtoArc::prove_byte_range_with` and `ProtoArc::prove_byte_range_path_with` compose a `FieldProof` (carrying only a `BytesTree`/`StringTree` digest stub for values above `inline_bytes_threshold`, never revealing untouched chunks) with a `ByteRangeProof` opening only the covering chunks plus `O(log N)` sibling digests per chunk-tree level. `ByteRangeProof::opened` explicitly records the exact chunk-aligned byte interval revealed alongside `requested`.
- **`BytesChunkLevels`:** retains chunk-tree levels for fast range proofs and incremental in-place updates (`update_in_place`) that rehash only dirty chunks and their ancestor spine.

## 3. Safe `MaskTree` Annotation Maps

Because a path's effective annotation is the sum of its ancestors' local annotations, applying an arbitrary `f: A -> B` node-by-node is only sound when `f` is a commutative-monoid homomorphism (`f(0) == 0` and `f(a + b) == f(a) + f(b)`):

- `MaskTree::map_homomorphic(f)` runs in `O(|tree|)` for verified homomorphisms (checkable with `verify_homomorphism`).
- `MaskTree::map_effective(f)` (`B: MaskGroup`) runs a single top-down Möbius inversion pass so `out.effective_at(p) == f(&self.effective_at(p))` holds identically for every path (including thresholds, clamps, and nonlinear costs).

## 4. `FunctorDemand`, `DerivedCache`, and Vectorized Masked Maps

- **`FunctorDemand` (`MaskTree<ZSet<DerivationId>>`):** generalizes `HydrationDemand` and `HashDemand` for content-addressed pure derivations (`DerivationId`). `affected_derivations(&write_mask)` restricts the demand trie directly via `self.demand.intersect(write_mask)` (with untouched-field and untouched-map-key pruning in `mobius_restrict`), running in `O(|write_mask| + |affected|)` rather than scanning all registered consumers. On release benchmarks, a single dirty page write against 4,096 registered consumers drops from `5.18 s` (linear scan) to `1.33 us` (constant in consumer count).
- **`DerivedCache<V>` with Cut-Pinned Retention & Region-Hash Singleflight Memoization (0.7.1):** attaches read-only side-by-side derived views keyed either by `(TreeHash, DerivationId)` (with `pin_cut`, `release_cut`, `reclaim_unpinned`, `with_max_entries`, and `SpanBoundDerived<V>` carry-forward) or by canonical `ProtoArc::region_hash(mask)` (`get_by_region`, `insert_by_region`, `get_or_compute_by_region`, `memoize_for_mask`, `memoize_for_mask_hydrating`). Because region-hash methods take `&self` and coalesce concurrent requests per key via a panic-safe `(Mutex, Condvar)` singleflight table, $N$ parallel forks requesting the same `region_hash(RX_reachable ∪ RO_reachable ∪ R_f)` run the derivation **once** and share the exact `Arc<V>` output — including across divergent forks that reconverge on the demanded region (**confluent fork recombination**). `IncrementalMapFold` updates abelian-group (`MaskGroup`) folds in `O(|dirty_keys|)`.
- **`ProtoArc::region_hash` & Cold Spine Hydration (0.7.1):** computes a canonical, domain-separated `TreeHash` (`b"protoarc:v4:region-hash"`) over the exact boundary frontier of any `RegionMask` across SHA-256, BLAKE3, and Keccak-256. `RegionMask::all()` returns `self.root_hash(alg)` in `O(1)`; fully-covered child `Message`, `ColdBytes`/`ColdString`, `ColdRepeated`, and `Radix16V1` `MerkleMap` boundaries hash in `O(1)` without descending or hydrating. `region_hash_hydrating` walks only the cold routing spine above `mask` (and only overlapping chunks for partial `ByteRange` slices), fetching zero disjoint siblings and zero covered cold boundary leaves. In a Harvard Stele (`code_root ⊥ data_root`), `ClosureDigest = region_hash(RX_reachable ∪ RO_reachable)` composes with input demand `R_f` into one unified `region_hash(RX ∪ RO ∪ R_f)` so edits to unreachable code pages or unrelated RW scratch pages preserve memo hits.
- **`masked_map_values` & `masked_map_fixed_bytes`:** shape-preserving maps that skip untouched subtrees in `O(1)`, check transformed byte slices before reallocating on no-op writes, and rehash each changed path once. For large mutable blobs, store pages in a `map<uint64, bytes>` (e.g. 4 KiB pages) so each edit copies at most one page rather than the entire buffer, or maintain `BytesChunkLevels::update_in_place` for incremental chunk rehashing. For fixed-layout byte columns across memory pages or tensors (`map<K, bytes>` or `repeated bytes`), `masked_map_fixed_bytes` uses `ExecutionHint` to select `ScalarInPlace`, contiguous `ColumnarBatch` (auto-vectorizable gather → kernel → scatter), or `ParallelColumnar` (`std::thread::scope` partitioned gather/kernel/scatter) followed by a single `MerkleMap::fork_batch`, guaranteed bit-identical in `TreeHash` to one-by-one scalar updates.

## 5. `protoarc-view` Decoders for EVM & ABCI/Celestia and Committed Demand Masks

`internal/arcstar/crates/protoarc-view` composes traced `Bytes` sources (`InTree`, `Pages`, `Derived`) directly with ProtoArc 0.7 `ByteRange` masks and proofs:

- **`rlp`:** strict canonical Ethereum RLP (`decode`, `eip1559_tx`, `list_item_bytes`) refusing non-minimal lengths, single-byte `0x81 < 0x80` encodings, and trailing bytes.
- **`ssz`:** fixed-offset O(1) Ethereum Beacon SSZ (`SszContainerSpec`, `beacon_block_header_spec`, `read_fixed_field`, `decode`, `variable_field_bytes`) reading strictly `[offset..offset+width)` without touching sibling fields or container length.
- **`json`:** strict RFC 8259 JSON (`parse`, `object_path`, `object_string_path`) refusing duplicate keys, trailing commas, and non-canonical numbers; composes over `http::body` (`Derived`) so JSON-RPC fields can be proved while HTTP `Authorization` headers remain strictly disjoint.
- **`celestia`:** Celestia 512 B DA shares (`read_share_namespace` touching strictly 29 bytes + page-length sentinel, `decode_share`, `share_payload`) and zero-re-serialization Cosmos `TxRaw` (`decode_tx_raw`, `tx_raw_field_bytes`).
- **Committed Demand Masks:** `ByteRegion::to_region_mask`, `ByteRegion::to_committed_mask_tree(&meta)` (content-addressed `CommittedMaskTree` ready for `ProtoArc` storage), and `ByteRegion::prove_in(&arc, &alg)` (`FieldByteRangeProof` over `InTree` or `Radix16V1` `Pages`).

## 6. Fail-Closed `ByteRange` Semantics & Qune Upgrade Checklist

Whole-value operations in `protoarc-tree` fail closed when given a `FieldPath` carrying a `ByteRange`:

- `ProtoArc::get`, `fork`, `hydrate_path`, `prove`, `prove_map_absence`, and `witness_update` return `ArcError::ByteRangeNotSupported { field_number }`.
- `FieldDiff::encode` (`diff_codec`) returns `DiffCodecError::ByteRangeNotSupported { field_number }`.
- Sub-value proofs use `ProtoArc::prove_byte_range_path_with`, and sub-value demand/conflict/disclosure tracking uses `RegionMask` / `MaskTree`.

**Before upgrading Qune (`qm`) to `protoarc` 0.7:** Qune's canonical path encoding and fold/admission path checks must explicitly handle or refuse `FieldPathElement.byte_range` (field 13) so sub-value paths cannot be silently dropped or coerced into whole-field edits.

## 7. Measured Release Before / After Benchmarks

Run `cargo run --release -p protoarc-view --example abci_evm_before_after_bench` (Apple Silicon release build):

| Workload | Before (0.6 / whole-value) | After (0.7 + `protoarc-view`) | Improvement |
|---|---|---|---|
| `FunctorDemand::affected_derivations` (`N = 16` consumers, 1 dirty page) | `194.8 us` | `1.47 us` | **133x faster** |
| `FunctorDemand::affected_derivations` (`N = 256` consumers) | `29.5 ms` | `1.32 us` | **22,411x faster** |
| `FunctorDemand::affected_derivations` (`N = 1,024` consumers) | `473.7 ms` | `1.41 us` | **336,031x faster** |
| `FunctorDemand::affected_derivations` (`N = 4,096` consumers) | `5.18 s` | `1.33 us` | **3,890,084x faster** (flat `O(1)` in `N`) |
| EVM 24 KiB smart-contract bytecode (1 jumped-to 4 KiB chunk) | `24,576 B` proof (`93 us` verify) | `4,096 B` proof (`4 us` verify) | **6.0x smaller**, **23x faster verify** |
| SSZ `BeaconBlockHeader` `state_root` | `1,747 ns` (`112 B` read) | `351 ns` (`32 B` read) | **5.0x faster**, **3.5x fewer bytes read** |
| EVM 512-tx RLP EIP-1559 block ingest + root (`Radix16V1` map) | `8.58 ms` (full RLP → `ProtoNode`) | `1.42 ms` (verbatim bytes; `46 us` on-demand view+prove) | **6.04x faster ingest**, 1 chunk opened |
| EVM HTTP → `Derived` body → JSON-RPC `method` proof | full request disclosed | `119 us` end-to-end (`Authorization` disjoint) | Sub-byte redaction verified |
| Celestia 1,024 × 512 B DA shares ingest + root | `0.73 ms` (1,024 `ProtoNode`s) | `0.33 ms` (raw 4 KiB `Pages`; `623 us` 1,024-share ns scan) | **2.20x faster ingest**, **128x smaller** proof (`4 KiB` vs `512 KiB`, `7 us` prove / `7 us` verify) |
