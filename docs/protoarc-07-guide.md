# ProtoArc 0.7 Guide: Byte Ranges, Radix-16 Proofs, FunctorDemand, and Vectorized Masked Maps

ProtoArc 0.7 extends the 0.6 mask algebra and commitment layer down into sub-byte regions, promoted Radix-16 map proofs, demand-driven side-by-side derivations, and shape-preserving vectorized batch maps over fixed-layout pages.

## 1. Byte Ranges in FieldPath, RegionMask, and MaskTree

`protoarc.FieldPathElement` ([proto/protoarc/path.proto](../proto/protoarc/path.proto)) adds an optional terminal field `ByteRange byte_range = 13` outside `oneof subscript`, so byte slices compose cleanly with direct bytes and string fields, repeated elements, map keys, and wildcards without breaking canonical wire compatibility:

- Direct field: `PathStep::byte_range(3, ByteRange::bounded(64, 128))` (`#3[bytes 64..128]`)
- Specific map page: `PathStep::key(1, 42u64).with_byte_range(ByteRange::bounded(64, 128))` (`#1[42u][bytes 64..128]`)
- Fixed-layout column across all pages: `PathStep::wildcard(1).with_byte_range(ByteRange::bounded(64, 128))` (`#1[*][bytes 64..128]`)
- Open-ended length-change region: `ByteRange::from(4096)` (`[bytes 4096..]`)

`MaskNode<A>` stores sorted, disjoint, coalesced `byte_ranges: Vec<(ByteRange, A)>` (serialized at field 3 of `protoarc.MaskTreeNode` in `CommittedMaskTree`). All `RegionMask` and `MaskTree` operations (`union`, `intersect`, `difference`, `is_subset`, `effective_at`, `support_region`, `add_region`, `meet`, `leq`, and Möbius -1 exclusions such as `pages[*][bytes 64..128] \ pages[7][bytes 64..128]`) evaluate byte intervals exactly with zero schema enumeration.

## 2. Cryptographic Byte-Range Proofs and Radix-16 Field Proofs

protoarc-rule (no-std + alloc) and protoarc-tree provide end-to-end verification under SHA-256, BLAKE3, and Keccak-256:

- **Promoted Radix-16 maps inside field, absence, and update proofs.** `CollectionSiblings::MapCollection(KeyedMapPath)` and `MapFieldAbsenceProof::MapCollectionAbsent` prove inclusion, absence, and nested child messages inside promoted Merkle maps in O(log_16 N) directly against the enclosing ProtoArc root. In 0.9.2, `WitnessFieldEdit::MapCollection`, `verify_and_update_radix16_v1*`, and `verify_and_update_batch_tree` extend this to sparse O(k log_16 N) authenticated map updates.
- **Byte-range proofs.** `ProtoArc::prove_byte_range_with` and `ProtoArc::prove_byte_range_path_with` compose a `FieldProof` (carrying only a `BytesTree` or `StringTree` digest stub for values above `inline_bytes_threshold`, never revealing untouched chunks) with a `ByteRangeProof` opening only the covering chunks plus O(log N) sibling digests per chunk-tree level. `ByteRangeProof::opened` explicitly records the exact chunk-aligned byte interval revealed alongside `requested`.
- **Incremental chunk levels.** `BytesChunkLevels` retains chunk-tree levels for fast range proofs and incremental in-place updates (`update_in_place`) that rehash only dirty chunks and their ancestor spine.

## 3. Safe MaskTree Annotation Maps

Because a path's effective annotation is the sum of its ancestors' local annotations, applying an arbitrary `f: A -> B` node-by-node is only sound when `f` is a commutative-monoid homomorphism ($f(0) = 0$ and $f(a + b) = f(a) + f(b)$):

- `MaskTree::map_homomorphic(f)` runs in O(|tree|) for verified homomorphisms (checkable with `verify_homomorphism`).
- `MaskTree::map_effective(f)` (`B: MaskGroup`) runs a single top-down Möbius inversion pass so `out.effective_at(p) == f(&self.effective_at(p))` holds identically for every path (including thresholds, clamps, and nonlinear costs).

## 4. FunctorDemand, DerivedCache, and Vectorized Masked Maps

- **FunctorDemand (`MaskTree<ZSet<DerivationId>>`).** Generalizes `HydrationDemand` and `HashDemand` for content-addressed pure derivations (`DerivationId`). `affected_derivations(&write_mask)` restricts the demand trie directly via `self.demand.intersect(write_mask)` (with untouched-field and untouched-map-key pruning in `mobius_restrict`), running in O(|write_mask| + |affected|) rather than scanning all registered consumers. On release benchmarks, a single dirty page write against 4,096 registered consumers drops from 5.18 s (linear scan) to 1.33 µs (constant in consumer count). In 0.9.2, `FunctorDemand::register_rep` / `release_rep` / `region_for_rep` and `DerivationId::for_rep` / `for_proto_wire*` / `for_schema_encoding` connect physical representations (including `RepId::ProtoWireExact`) to the same demand machinery, and `OrderedIndexCatalog` drives cold-spine ordered secondary indexes directly from `FunctorDemand`.
- **DerivedCache with cut-pinned retention, policy budgets, and region-hash singleflight memoization.** Attaches read-only side-by-side derived views keyed by `(TreeHash, DerivationId)`, multi-derivation `(region_hash, DerivationId)` (`get_by_region_for`, `insert_by_region_for`, `get_or_compute_by_region_for`, `memoize_derivation_for_mask*`, `evict_region_derivation`, `pin_cut_shared`, `release_cut_shared`, `reclaim_unpinned_shared`), or zero-hashing volatile `Weak<ProtoNode>` identity (`memoize_for_arc`, promoting transparently to `(root_hash, DerivationId)` once `tree_hash()` is computed). In 0.9.2, `DerivedCachePolicy` (`max_entries`, `max_bytes`, `CacheBudgetScope::UnpinnedOnly` default vs. `TotalResident`, configurable `dead_sweep_probe` defaulting to `DEFAULT_DEAD_SWEEP_PROBE = 16`, `disabled()`, `unbounded()`, `set_policy`), `CacheWeight`, and `DerivedCacheStats` account for guaranteed Cut-pinned retention separately from unpinned eviction budgets, backed by O(log N) split `BTreeMap` LRU eviction and panic-safe singleflight coalescing across divergent reconvergent forks. `IncrementalMapFold` updates abelian-group folds in O(|dirty_keys|).
- **ProtoArc::region_hash and cold spine hydration.** Computes a canonical, domain-separated tree hash (`protoarc:v4:region-hash`) over the exact boundary frontier of any `RegionMask` across SHA-256, BLAKE3, and Keccak-256. `RegionMask::all()` returns `self.root_hash(alg)` in O(1); fully covered child messages, cold bytes/strings, cold lists, and Radix-16 maps hash in O(1) without descending or hydrating. `region_hash_hydrating` walks only the cold routing spine above `mask` (and only overlapping chunks for partial byte-range slices), fetching zero disjoint siblings and zero covered cold boundary leaves.
- **Shape-preserving masked maps (`masked_map_values` and `masked_map_fixed_bytes`).** Skip untouched subtrees in O(1), check transformed byte slices before reallocating on no-op writes, and rehash each changed path once. For large mutable blobs, store pages in a `map<uint64, bytes>` (for example 4 KiB pages) so each edit copies at most one page rather than the entire buffer, or maintain `BytesChunkLevels::update_in_place` for incremental chunk rehashing. For fixed-layout byte columns across memory pages or tensors, `masked_map_fixed_bytes` uses `ExecutionHint` to select `ScalarInPlace`, contiguous `ColumnarBatch`, or `ParallelColumnar` followed by a single `MerkleMap::fork_batch`, guaranteed bit-identical in tree hash to one-by-one scalar updates.

## 5. Views for EVM and ABCI/Celestia and Committed Demand Masks

protoarc-view (`crates/protoarc-view`) composes traced byte sources (`InTree`, `ColdInTree`, `Pages`, `Derived`) directly with ProtoArc byte-range masks and proofs:

- **rlp:** strict canonical Ethereum RLP (`decode`, `eip1559_tx`, `list_item_bytes`) refusing non-minimal lengths, single-byte `0x81 < 0x80` encodings, and trailing bytes.
- **ssz:** fixed-offset O(1) Ethereum Beacon SSZ (`SszContainerSpec`, `beacon_block_header_spec`, `read_fixed_field`, `decode`, `variable_field_bytes`) reading strictly `[offset..offset+width)` without touching sibling fields or container length.
- **json:** strict RFC 8259 JSON (`parse`, `object_path`, `object_string_path`) refusing duplicate keys, trailing commas, and non-canonical numbers; composes over `http::body` (`Derived`) so JSON-RPC fields can be proved while HTTP Authorization headers remain strictly disjoint.
- **celestia:** Celestia 512 B DA shares (`read_share_namespace` touching strictly 29 bytes plus page-length sentinel, `decode_share`, `share_payload`) and zero-re-serialization Cosmos `TxRaw` (`decode_tx_raw`, `tx_raw_field_bytes`).
- **Committed demand masks:** `ByteRegion::to_region_mask`, `ByteRegion::to_committed_mask_tree(&meta)` (content-addressed `CommittedMaskTree` ready for ProtoArc storage), and `ByteRegion::prove_in(&arc, &alg)` (`FieldByteRangeProof` over `InTree` or Radix-16 `Pages`).

## 6. Fail-Closed ByteRange Semantics and Downstream Upgrade Checklist

Whole-value operations in protoarc-tree fail closed when given a `FieldPath` carrying a `ByteRange`:

- `ProtoArc::get`, `fork`, `hydrate_path`, `prove`, `prove_map_absence`, and `witness_update` return `ArcError::ByteRangeNotSupported { field_number }`.
- `FieldDiff::encode` returns `DiffCodecError::ByteRangeNotSupported { field_number }`.
- Sub-value proofs use `ProtoArc::prove_byte_range_path_with`, and sub-value demand, conflict, and disclosure tracking use `RegionMask` and `MaskTree`.

**Downstream integration checklist:** Any host system that wraps or re-encodes `protoarc.FieldPath` (such as custom fold engines or admission checks) must explicitly handle or refuse `FieldPathElement.byte_range` (field 13) so sub-value paths cannot be silently dropped or widened into whole-field edits.

## 7. Measured Release Before / After Benchmarks

Run `cargo run --release -p protoarc-view --example abci_evm_before_after_bench` (Apple Silicon release build):

| Workload | Before (0.6 / whole-value) | After (0.7 + protoarc-view) | Improvement |
|---|---|---|---|
| `FunctorDemand::affected_derivations` (N = 16 consumers, 1 dirty page) | 194.8 µs | 1.47 µs | 133x faster |
| `FunctorDemand::affected_derivations` (N = 256 consumers) | 29.5 ms | 1.32 µs | 22,411x faster |
| `FunctorDemand::affected_derivations` (N = 1,024 consumers) | 473.7 ms | 1.41 µs | 336,031x faster |
| `FunctorDemand::affected_derivations` (N = 4,096 consumers) | 5.18 s | 1.33 µs | 3,890,084x faster (flat O(1) in N) |
| EVM 24 KiB smart-contract bytecode (1 jumped-to 4 KiB chunk) | 24,576 B proof (93 µs verify) | 4,096 B proof (4 µs verify) | 6.0x smaller, 23x faster verify |
| SSZ `BeaconBlockHeader` `state_root` | 1,747 ns (112 B read) | 351 ns (32 B read) | 5.0x faster, 3.5x fewer bytes read |
| EVM 512-tx RLP EIP-1559 block ingest + root (Radix-16 map) | 8.58 ms (full RLP to ProtoNode) | 1.42 ms (verbatim bytes; 46 µs on-demand view+prove) | 6.04x faster ingest, 1 chunk opened |
| EVM HTTP to Derived body to JSON-RPC method proof | Full request disclosed | 119 µs end-to-end (Authorization disjoint) | Sub-byte redaction verified |
| Celestia 1,024 x 512 B DA shares ingest + root | 0.73 ms (1,024 ProtoNodes) | 0.33 ms (raw 4 KiB Pages; 623 µs 1,024-share ns scan) | 2.20x faster ingest, 128x smaller proof (4 KiB vs 512 KiB, 7 µs prove / 7 µs verify) |
