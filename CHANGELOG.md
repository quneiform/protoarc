# Changelog

All notable changes to `protoarc` are documented in this file.

## [0.8.0] - 2026-12-26

### Cold Sub-Value Byte Ranges and no-std Update Witnesses
- **Cold byte-range reads and PatchTree mutations (protoarc-tree, protoarc-view):**
  Added `get_bytes_slice`, `get_bytes_slice_hydrating`, `get_bytes_len_hydrating`, `fork_patch_hydrating`, `fork_patch_with_inverse_hydrating`, and `prove_byte_range_hydrating` on `ProtoArc`, plus `ColdInTree` and `put_patch_hydrating` in protoarc-view. Reads, proofs, and fixed-width sub-chunk overwrites over cold chunked bytes or string leaves now touch only the ancestor spine and dirty 4 KiB chunks without hydrating untouched chunks.
- **no-std byte-range update witnesses (protoarc-rule, protoarc-tree):**
  Added `FieldByteRangeUpdateWitness`, `verify_and_update_field_byte_range`, and `witness_byte_range_overwrite` (hot and cold-hydrating) across SHA-256, BLAKE3, Keccak-256, None/PlainHash redaction modes, and Radix-16 map paths, with chunk-boundary-safe UTF-8 validation on string leaves.

### Unified Codegen Structural Sharing and Radix-16 Select Parity
- **Sub-record structural sharing in generated Merkle wrappers (protoarc-codegen):**
  Upgraded generated `<Msg>Merkle` wrappers to preserve unchanged nested sub-message nodes, Radix-16 Merkle maps, byte buffers, and cached 4 KiB leaf digests across mutations. Completed incremental `patch_cached_arc` across nested, map, repeated, oneof, and unknown-field deltas, and added zero-wire `from_arc`, typed copy-on-write editors (`edit_sub_*`, `edit_map_*`, `edit_vec_*`), `apply_patch_tree`, `select_arc`, `region_hash`, and `witness_byte_range_overwrite`.
- **Radix-16 projection parity (protoarc-tree):**
  Completed native `MerkleMap` support across `select`, `drop`, `apply`, and `select_hydrating`, preserving `MapScheme::Radix16V1` and hydrating only the O(k log_16 N) requested key paths on cold projections.

### First-Class ArcStar Crates
- **Workspace and facade promotion (protoarc-arcstar, protoarc-der, protoarc-layout):**
  Promoted the descriptor-driven non-protobuf binary commitment stack — including `arcstar.proto` (options 50871 and 50872), `arcstar_lowering.proto`, and `docs/arcstar-spec.md` — to top-level workspace crates and optional root features (`arcstar`, `der`, `layout`). Added bidirectional `RangeProof::from_protoarc_byte_range_proof` conversion and a 36-certificate MIT/Apache-2.0 synthetic X.509 v3 DER test corpus for clean public builds.

### Declarative Cut-Bound Derived Indexes and Cross-Worker Shared Block Pool
- **Declarative derived secondary indexes (proto/protoarc/derived_index.proto, protoarc-rule, protoarc-tree, protoarc-wire):**
  Added protobuf field option 50403 (`protoarc.derived_index`) for cumulative counts, windowed interval sets, and concept-group rollups; descriptor extraction via `extract_derived_index_specs`; O(|delta| log_16 N) structural map diffing (`MerkleMap::try_diff_entries`); incremental `CommittedDerivedIndex` maintenance with zero-count pruning, exact interval un-coalescing on deletion, and a bridge into `CutBoundDerivedIndex`; and no-std `protoarc.cut.v1` `CutCommitment` verifiers for inclusion, matched absence, chunked windowed washout (opening 16 to 32 bracketing bytes), and cut-to-cut transitions.
- **Cross-worker shared block pool and O(1) branching (protoarc-tree):**
  Added a 64-shard content-addressed `SharedBlockPool`, `MemProvider::new_pooled`, `branch_head`, `import_pooled_closure`, `dehydrate_pooled`, and `sweep_retained` so parallel branched workers share newly computed subtrees without duplicating block buffers while keeping per-worker manifests, snapshots, and garbage collection isolated.

### Formal Verification and Library Hardening
- **TLC-verified 6-model TLA+ suite and runtime fixes (proofs/tla, protoarc-tree):**
  Landed cut-pinned LRU protection in `RegionMemoStore`, `pending_unreclaimed` checkpoint WAL draining in `ProtectedSlabProvider`, and a 24-check TLC suite (6 positive models across 19.57 million distinct states plus 18 bug-injection negative controls).
- **Six P0 library hardening fixes (protoarc-codegen, protoarc-tree):**
  Fixed proto3 zero-reset diffing in generated Merkle wrappers, fail-closed cold-bucket handling in `IncrementalMapFold` and `MerkleMap::try_for_each_entry`, 32-bit Möbius weights in `RegionMask` past 127 overlapping masks, Möbius exclusion safety and `MerkleMap` traversal in cross-cut differencing, non-canonical chunk-tree DAG amplification guards (while allowing canonical trailing singleton non-root chunk nodes), and OS-evictable file slab defaults plus closed-epoch guards in `CasArena`.

## [0.7.1] - 2026-12-25

### Canonical `ProtoArc::region_hash` & Singleflight Region-Hash Memoization
- **`ProtoArc::region_hash` & Hydrating Cold-Spine Digest (`protoarc-tree::region_hash`, `protoarc`):**
  Added `ProtoArc::region_hash`, `region_hash_with_alg`, `region_hash_hydrating`,
  `region_hash_hydrating_with_alg`, and `TAG_REGION_HASH` (`b"protoarc:v4:region-hash"`).
  - Returns a deterministic empty-region digest for `RegionMask::empty()` and `self.root_hash(alg)`
    in $O(1)$ without descending for `RegionMask::all()`.
  - Enforces the Frame Law (mutations disjoint from `mask` leave `region_hash(mask)` bit-identical)
    and Hot-vs-Cold parity: fully-covered child `Message`, `ColdBytes`/`ColdString`, `ColdRepeated`,
    and `Radix16V1` `MerkleMap` boundaries hash directly in $O(1)$ without descending or hydrating.
  - Fails closed (`ArcError::{ColdNode, ColdBytes, ColdList}`) on partial cold interiors without a
    `BlockStore`; `region_hash_hydrating*` fetches only cold routing spine nodes along `mask` (and
    only overlapping chunks for partial `ByteRange` slices), reading zero disjoint siblings and zero
    fully-covered cold boundary leaves.
- **Region-Hash-Keyed Singleflight `DerivedCache<V>` (`protoarc-tree::functor`, `protoarc`):**
  Extended `DerivedCache<V>` (preserving 100% of `0.7.0` APIs) with thread-safe `&self`
  region-hash memoization and per-key `(Mutex, Condvar)` singleflight coalescing:
  `get_by_region`, `insert_by_region`, `remove_by_region`, `get_or_compute_by_region`,
  `memoize_for_mask`, `memoize_for_mask_with_alg`, `memoize_for_mask_hydrating`,
  `memoize_for_mask_hydrating_with_alg`, `MemoizeError<E>`, and telemetry accessors
  (`region_len`, `region_hits`, `region_misses`, `region_coalesced`).
  - Concurrent callers requesting the same `region_hash` run `compute` once and share the exact
    `Arc<V>` handle; a RAII in-flight guard cleans up and wakes waiters on `Err` or panic so no
    caller can deadlock.
  - Unifies Harvard Stele `ClosureDigest = region_hash(RX_reachable ∪ RO_reachable)` with input
    demand `R_f` into a single `region_hash(RX ∪ RO ∪ R_f)` key, enabling confluent fork
    recombination across divergent histories.

### Hydration, Custom `Radix16V1` Threshold Safety & `#![no_std]` Proof `serde`
- **`ColdBytes` / `ColdString` Support in `hydrate_region` (`protoarc-tree::hydration`):**
  Completed `hydrate_node_region` so cold byte/string leaves (`ColdBytes`, `ColdString`) hydrate
  from the `BlockStore` across top-level fields, `Repeated` elements, inline `Map` entries, and
  `Radix16V1` `MerkleMap` entries rather than remaining cold.
- **Custom `MapScheme::Radix16V1` Threshold Safety (`protoarc-rule::codec`, `protoarc-tree`):**
  Added `decode_node_block_any_map_scheme` and `decode_node_body_any_map_scheme` and wired them
  into `extract_protoarc_children`, `decode_cold_child`, `hydrate_node_region`, and
  `project_regional_hold` so `StorageProvider::reclaim_unreachable` and cold hydration trace
  `Radix16V1 { threshold: 0 }` and mixed-threshold `MerkleMap` blocks reliably without manual
  child-edge workarounds.
- **Lazy `MerkleMap` TRE Lookup Fix (`protoarc-tree`):**
  Fixed lazy `MerkleMap` tree-entry lookups so cold-backed `Radix16V1` map reads resolve cleanly
  against dehydrated slabs.
- **Optional `#![no_std]` `serde` Feature on `protoarc-rule` (`crates/protoarc-rule`):**
  Added optional `serde` feature (`serde = { version = "1.0", default-features = false, features = ["derive", "alloc"], optional = true }`)
  deriving `Serialize`/`Deserialize` on all proof and update-witness types for zero-boilerplate
  host ↔ zkVM guest witness transport across RISC Zero, Open Magnetar, and Lattice Jolt Whiteout.

### Canonical `0.7.1` Benchmark Manifest & Reproduction Suites
- **Single-Source-of-Truth `bench/paper_cohorts.toml` & `--paper-cohort` Invoker (`bench/`):**
  Unified cohort definitions and naming across RQ1–RQ5, added the 10-point crossover sweep,
  Track 2B `Bare HAMT (rpds)` multithreaded scaling on the exact Track 2A setup, Track 5g
  `region_hash` singleflight memoization benchmark, and RQ5.2 verifiable-negative (`Indexed
  Negative (Query)` + `Derived Index Update (Per-Write)`) ZK cohorts with mandatory cold-slab
  hydration and tamper-canary gates.

## [0.7.0] - 2026-12-24

### Byte-Range Paths, Proofs & `Radix16V1` `FieldProof` Integration
- **`ByteRange` on `FieldPath` (`proto/protoarc/path.proto`, `protoarc-rule`, `protoarc-wire`):**
  Added `ByteRange` (`start: u64`, optional `end: u64` for half-open `[start, end)` and
  open-ended `[start, ∞)`) at field 13 of `FieldPathElement` outside `oneof subscript`, so byte
  slices compose with direct `bytes`/`string` fields, repeated elements, map keys, and wildcards
  (e.g. `#1[*][bytes 64..128]`) while keeping V1–V6 canonical wire encodings byte-identical.
- **Byte-Range Proofs & Incremental Chunk Levels (`protoarc-rule::proof`, `protoarc-tree::byte_range`):**
  Added `ByteRangeProof`, `ChunkLevelSiblings`, `FieldByteRangeProof`, `BytesChunkLevels`
  (with incremental dirty-chunk `update_in_place`), `ProtoArc::prove_byte_range*`,
  `verify_byte_range_proof`, and `verify_field_byte_range_proof` across SHA-256, BLAKE3, and
  Keccak-256, opening only the covering chunks plus `O(log N)` siblings while reporting exact
  `opened` vs `requested` byte bounds.
- **`Radix16V1` `MerkleMap` inside `FieldProof` & `MapFieldAbsenceProof` (`protoarc-rule`, `protoarc-tree`):**
  Added `KeyedMapPath`, `CollectionSiblings::MapCollection`, and
  `MapFieldAbsenceProof::MapCollectionAbsent`, enabling `O(log_16 N)` inclusion, absence,
  nested-message, and single-page byte-range proofs directly against the enclosing `ProtoArc`
  root hash across SHA-256, BLAKE3, and Keccak-256.
- **ArcStar ↔ ProtoArc 0.7 Interop (`protoarc-view`, `protoarc-arcstar`):**
  Added `ByteRegion::to_region_mask` (bit-granular view regions → byte-granular `RegionMask`),
  `ByteRegion::prove_in` (end-to-end `FieldByteRangeProof` over `Pages` / `Radix16V1` maps),
  and `RangeProof::to_protoarc_byte_range_proof` (lossless conversion to `no_std`
  `protoarc_rule::ByteRangeProof`).
- **`MaskTree<A>` / `RegionMask` Byte-Range Algebra & Safe Annotation Maps (`protoarc-tree::mask_tree`, `proto/protoarc/mask_algebra.proto`):**
  Added sorted disjoint `byte_ranges` on `MaskNode<A>` (and `MaskTreeNode` field 3 in
  `CommittedMaskTree`) with full Möbius `-1` exclusion, `RegionMask::byte_ranges_for` /
  `root_byte_ranges`, `verify_homomorphism`, `MaskTree::map_homomorphic` (for monoid
  homomorphisms), and exact top-down Möbius `MaskTree::map_effective` (for arbitrary
  non-homomorphic annotation maps).

### `FunctorDemand`, Side-by-Side `DerivedCache`, & Vectorized Masked Maps
- **Sublinear `FunctorDemand` & Cut-Pinned `DerivedCache` (`protoarc-tree::functor`, `mask_tree`):**
  Added `MaskTree<ZSet<DerivationId>>`-backed per-region derivation demand tracking whose
  `affected_derivations(&write_mask)` restricts directly via `MaskTree::intersect` with
  untouched-field / untouched-map-key pruning in `mobius_restrict` (`1.33 us` vs `5.18 s` linear
  scan at 4,096 consumers), content-addressed `(TreeHash, DerivationId)` side-by-side derived view
  caching with cut-pinned retention (`pin_cut`, `release_cut`, `reclaim_unpinned`,
  `with_max_entries` LRU eviction of unpinned entries), and `O(|dirty|)` `IncrementalMapFold`.
- **Shape-Preserving Vectorized Masked Maps (`protoarc-tree::functor`):** Added
  `masked_map_values` (with no-op slice-change avoidance before copying buffers),
  `masked_map_fixed_bytes`, `ExecutionHint` (`ScalarInPlace`, `ColumnarBatch`, `ParallelColumnar`
  via `std::thread::scope`), and SIMD-friendly `ByteColumnKernels` (`xor_u64_le`, `add_u64_le`,
  `scale_clamp_u32_le`), verified bit-exact against plain one-by-one scalar updates across SHA-256,
  BLAKE3, and Keccak-256.
- **Fail-Closed `ByteRange` on Whole-Value Surfaces (`protoarc-tree::node`, `diff_codec`):**
  Added `ArcError::ByteRangeNotSupported` (enforced by `require_exact` across `get`, `fork`,
  `hydrate_path`, `prove`, `prove_map_absence`, and `witness_update`) and
  `DiffCodecError::ByteRangeNotSupported` (enforced by `FieldDiff::encode`).
- **EVM & ABCI/Celestia `protoarc-view` Decoders & Committed Demand Masks (`crates/protoarc-view`):**
  Promoted `protoarc-view` to a first-class workspace and `Qrate.toml` crate (`protoarc` feature
  `view`) with strict traced `rlp`, `ssz`, `json`, and `celestia` (512 B DA shares + Cosmos
  `TxRaw`) decoders composable with `Pages`, `Derived`, and `InTree`, plus
  `ByteRegion::to_committed_mask_tree`, `put_patch`, and the `abci_evm_before_after_bench`
  release benchmark.
- **Canonical `PatchTree` (`PFD2`), Span-Tied `DerivedCache`, & Quantitative 3-Region Disclosure (`protoarc-tree::patch_tree`, `functor`, `exposure`):**
  Added overlap-free `PatchTree` with `BytePatchOp::{Overwrite, Splice}`, canonical `PFD2` wire
  encoding (`version = 2`), sequential composition (`compose`), exact inverses
  (`fork_patch_with_inverse`), `SpanBoundDerived<V>` zero-copy carry-forward / incremental
  field planning (`DerivedCache::plan_or_carry_forward`), and `ExposureTracker::audit_byte_range_proofs`
  quantifying Carrier, Read, Opened, Collateral, Collateral-Sensitive, and cross-cut Novel bytes.
- **Unified ArcStar Layer (`internal/arcstar/crates/*`, `Qrate.toml`):**
  Added `protoarc_layout::view` over `protoarc_view::Bytes` (`Pages` / `InTree` / `Derived`)
  for single-page `Radix16V1` C-struct proofs, updated `protoarc-arcstar` `schema_root` to
  accept schemas carrying `protoarc.sieve` (`50401`) and `protoarc.algebra` (`50402`), and wired
  `protoarc-arcstar`, `protoarc-der`, and `protoarc-layout` in `Qrate.toml` under `INTERNAL-ONLY`
  markers.

## [0.6.2] - 2026-12-24

### `MmapProtectedSlab` Zero-Heap `PASG` v2 Index & Linux 4 KiB Slab-Pack Fix
- **Zero-heap `PROT_READ` mmapped `PASG` v2 (`global.idx`) (`protoarc-tree::protected_slab`):**
  Replaced the eager in-heap global hash table with a `PROT_READ` memory-mapped sorted `PASG` v2
  index featuring an adaptive prefix directory and $O(|\text{delta}|)$ streaming 2-way merge on
  compaction — cutting `1.30 GiB` live anonymous heap by `98.4%` (`584 MiB` → `9.5 MiB`), cold
  reopen latency from `733 ms` → `3.55 ms`, and the zero-swap RAM floor from `768 MiB` → `64 MiB`.
- **Linux 4 KiB page-size large-chunk isolation threshold (`protoarc-tree::protected_slab`):**
  Fixed large-chunk slab isolation to `(small_capacity / 4).min(64 KiB).max(page_size)`, preventing
  slab and VMA explosion on Linux 4 KiB kernels (`49,155` → `6` slabs).
- **Index cleanup, transparent upgrade & observability (`protoarc-tree::protected_slab`):**
  Removed eager `SlabMeta::hashes` heap duplication; added transparent in-place upgrade from legacy
  `PASG` v1 `global.idx` files to v2; exposed `large_chunk_threshold()`, `delta_index_len()`, and
  `mmapped_index_len()`.

## [0.6.1] - 2026-12-23

### Dynamic Multi-Algorithm Hash Demand & Regional Materialization
- **`HashDemand` (`protoarc-tree::hydration`):** Added `MaskTree<ZSet<AlgorithmId>>`-backed
  reference-counted per-region hash algorithm registration and release, paired with
  `materialize_alg_region` and `evict_alg_region`.
- **Per-Node Cached Algorithm Management (`protoarc-tree::node`):** Added
  `ProtoNode::cached_algorithms`, `evict_cached_algorithm`, and `without_cached_algorithm` for
  selective multi-algorithm digest caching and eviction without mutating structural content.
- **Algorithm-Generic Hydration & Regional Holds (`protoarc-tree::hydration`):** Added
  `hydrate_region_with(&alg)` and `project_regional_hold_with(&alg)`, removing the hardcoded
  `Sha256Alg` assumption inside `project_held_rec`.

### Cold Hydration & Compatibility Fixes
- **Cold-to-hot `MerkleMap` hydration (`protoarc-tree::hydration`):** Fixed newly inserted keys
  being dropped during cold-to-hot hydration by comparing `MerkleMap` pointers with
  `!next_mm.ptr_eq(&cur_mm)` instead of value equality.
- **Nested `Radix16V1` `MerkleMap` cold decoding (`protoarc-tree::hydration`):** Extended
  `decode_cold_child` to decode nested `Radix16V1` `MerkleMap` collections (`0x12 MapCollection`)
  inside child `Message` nodes.
- **Deprecated module path compatibility (`protoarc-tree`, `protoarc`):** Restored deprecated
  `sealed` and `sealed_provider` module re-exports under `mmap-protected-slab` / `mmap-sealed`.

## [0.6.0] - 2026-12-23

ProtoArc 0.6 introduces the Open 4-Class Mask Algebra Engine, content-addressed `CommittedMaskTree`
(`protoarc/mask_algebra.proto`), a dense `u128` shallow-field bitmask fast path on `RegionMask`,
demand-driven partial Thing hydration (`HydrationDemand` + `hydrate_region` / `dehydrate_region`),
regional `Hold` closure projection (`project_regional_hold` / `project_held_hashes`), three-level
disclosure & exposure accounting (`ExposureTracker`, `novel_region_for_value`,
`check_cross_cut_differencing`), and major `ProtectedSlabProvider` / `MmapProtectedSlab`
single-`fsync` WAL, MVCC `born_seq`, and `ColdOrderedView` cache performance improvements.

### Open 4-Class Mask Algebra & Committed MaskTrees
- **`proto/protoarc/mask_algebra.proto` (`edition = "2023"`):** Generated and bundled in
  `protoarc-wire` alongside `protoarc/path.proto` with extension `50402`
  (`[(protoarc.algebra) = ...]`), `AlgebraClass`, `BuiltinAlgebra`, `CustomAlgebraSpec`, and
  `CommittedMaskTree` (all 4 Protobuf `MapKey` types, bounded/open-ended `IndexRange`s, and
  guarded entries).
- **`CommittedMaskTree` (`protoarc-tree`):** `MaskTree::to_proto_arc` / `from_proto_arc` /
  `root_hash` and `RegionMask::to_proto_arc` / `from_proto_arc` / `root_hash` commit mask trees
  directly as content-addressed `ProtoArc`s with order-independent `TreeHash`.
- **Dense `u128` shallow-field fast path (`protoarc-tree`):** `RegionMask` accelerates
  `is_disjoint`, `is_subset`, `contains`, `union`, `intersect`, `difference`, and
  `symmetric_difference` over shallow whole-field masks (`1..=128`) in single-word bit ops,
  verified against all 5 oracle proof suites in `mask_tree_proof.rs`.
- **4-Class Algebra Traits & Tier 1/2 Engine (`protoarc-tree` + `protoarc-wire`):** Added
  `JoinSemilattice`, `Lattice`, native Tier 1 types (`MinU64`, `MaxU64`, `BitsetOr`,
  `CappedAddU64`, `AddI64Vec`), `MaskTree::join` / `leq` / `meet` / `support_region` /
  `add_region`, `GuardedMaskTree`, `extract_message_algebra_plan` (`50402`),
  `ProductAlgebraEngine`, `CustomAlgebraRegistry`, exhaustive `(a, b, c)` law verification
  (`verify_algebra_laws`), `fold_canonical`, and schema-driven `expand_positive_region`.

### Demand-Driven Hydration, Regional Holds & Three-Level Exposure Accounting
- **`HydrationDemand` & Partial Unpacking (`protoarc-tree::hydration`):** `MaskTree<i64>`
  refcounted demand tracker returning strictly `to_fetch` / `newly_cold` delta `RegionMask`s,
  paired with `hydrate_region` and `dehydrate_region` (zero redundant block reads, zero reads for
  excluded siblings).
- **Regional `Hold` Closure Projection (`protoarc-tree::hydration`):** `project_regional_hold`
  separates partial ancestor `spine_hashes` from GC-safe `held_subtree_roots` so GC can reclaim
  excluded sibling subtrees while keeping every held block intact.
- **Three-Level Exposure Accounting (`protoarc-tree::exposure`):** Level 1 `ExposureTracker`
  (`DisclosureStats` release caps + quasi-identifier combination suppression), Level 2
  `novel_region_for_value` (`TreeHash` novelty pruning), and Level 3 `diff_region_between_cuts` /
  `check_cross_cut_differencing` (cross-cut cohort differencing detection).

### `MmapProtectedSlab` / `ProtectedSlabProvider` Performance (included from `main` `51e5e08`)
- Single-`fsync` `PMWD` WAL metadata commits (eliminating per-commit `manifests.bin` rewrites),
  MVCC `born_seq` replacing duplicate `live_synced: Arc<HashSet<TreeHash>>`, and a bounded
  `1,024`-entry `ColdOrderedView` bucket decode cache (`26–59×` faster point reads, `3.3–10.8×`
  faster sync writes, `5.6–9.6×` faster 6-validator Commonware Multimmit Commit p50).

### Benchmarks
- Added Track 5 (`--track algebra`) to `bench/protoarc-05-suite` measuring all ProtoArc `0.6`
  primitives against direct baselines.

## [0.5.1] - 2026-12-23

### Crates.io Packaging & Release Hygiene
- **`protoarc-wire` standalone packaging:** Bundled `crates/protoarc-wire/proto/protoarc/path.proto`
  with an automatic `build.rs` local-first lookup and a byte-equality sync test against
  `proto/protoarc/path.proto`, enabling standalone `cargo publish` for all 8 workspace crates
  (`protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-codegen`, `protoarc-store-redb`,
  `protoarc-store-sqlite`, `protoarc-store-fjall`, `protoarc`).
- **Root crate `include` allowlist:** Anchored root `Cargo.toml` `include` patterns (`/README.md`,
  `/src/**`, `/tests/**`, `/examples/**`, etc.) so `devnotes/`, `bench/`, `proofs/`, and
  `scripts/` are excluded from the published `protoarc` `.crate` archive.
- **Copybara & metadata polish:** Excluded root `BUILD.bazel` alongside `**/BUILD.bazel` and
  `Qrate.toml` in `copy.bara.sky`; aligned dev-dependency versions across store crates and updated
  `protoarc-codegen` description to v0.5.

### Post-Quantum zkVM Support: Open Magnetar (`BinarySpartan` RV64I, `provable-120`)
- Added **Open Magnetar** (`provable-120`, strict `RV64I`, standard-hash `SHA-256` / `SHA-384`
  PQ, non-hiding) alongside Lattice Jolt Akita and Lattice Jolt Whiteout (`akita,zk`) in
  `docs/protoarc-05-guide.md` and `README.md`, verified end-to-end against `protoarc-rule 0.5.1`
  (`#![no_std]`):
  - `K = 4,096` single-entry disclosure: **`765.7 ms`** (`59.1×` faster and `25.6×` lower Peak RSS
    than flat Protobuf at `45.2 s` / `25.7 GiB`; salted `Radix16V1`: `826.5 ms`, `54.7×`).
  - `K = 256` federated OpenSAFELY cohort: **`379.6 ms`** on $O(1)$ `context`-ineligible
    (`114.8×` vs. monolithic flat, `5.23×` vs. manual `Flat 4-Plane Split`), **`687.7 ms`** on
    $O(\log_{16} K)$ positive (`63.3×` vs. flat, `2.89×` vs. `Flat 4-Plane Split`; `SHA-384`
    ~128-bit quantum BHT: `1,211.9 ms`), and **`18.60 s`** on $\Omega(K)$ excluded (`2.34×` vs.
    monolithic flat).

## [0.5.0] - 2026-12-23

ProtoArc 0.5 introduces pluggable physical storage providers with Hold-based retention and
closed-index reclamation, speculative copy-on-write branching (`CasArena` + `EpochScope`),
`MmapProtectedSlab` v2 (`active.wal`, `PASG` global index, online `ReadGuard`-safe compaction),
lazy `MerkleMap` cold loading with cached-leaf dehydration, 1D ordered & 2D–4D Morton indexing
with verifiable range/box proofs, the generic `MaskTree<A>` + Möbius-inversion `RegionMask`
Boolean algebra, and four TLC-verified TLA+ safety models — while preserving 100% `v0.4` `PARC3`
root compatibility (`inline_bytes_threshold = 256, chunk_size = 4096, arity = 4`).

### Storage Providers, Holds & Durability
- **`StorageProvider` interface & shared conformance suite (`protoarc-tree`):** Unified
  `SnapshotView` (volatile Hold), `PublishedManifest` (`pinned_roots` + `delivery_roots` durable
  Holds), `ReadGuard` (`FrozenLeaf` / `RedbBlockGuard`), `SyncMode` (`Buffered` / `Synced`),
  `VerifyMode` (`TrustedMetadata` / `OnRead` / `FullScan`), closed-index `reclaim_unreachable`,
  and fail-closed `BlockWriter::try_retain`.
- **`MemProvider` (`protoarc-tree`, `#![forbid(unsafe_code)]`):** Reference in-memory provider
  with `Buffered`/`Synced` watermark simulation (`simulate_crash_reopen`) and closed-index GC.
- **`RedbProvider` (`crates/protoarc-store-redb`, `#![forbid(unsafe_code)]`):** Shadow-paged ACID
  COW B-tree provider with zero-copy `RedbBlockGuard`, single-transaction `BulkIngestWriter`, and
  native `OrderedReader` / `OrderedWriter`.
- **`SqliteProvider` (`crates/protoarc-store-sqlite`, `#![forbid(unsafe_code)]`):** Bundled
  SQLite WAL B-tree provider (`synchronous=FULL`, `fullfsync=ON`) with MVCC WAL snapshots,
  group commits, and native `OrderedReader` / `OrderedWriter`.
- **`FjallProvider` (`crates/protoarc-store-fjall`, `#![forbid(unsafe_code)]`):** Pure-Rust LSM
  provider (`PersistMode::SyncAll`) with zero-copy value guards, MVCC snapshots, and native
  `OrderedReader` / `OrderedWriter`.
- **`ProtectedSlabProvider` / `MmapProtectedSlab` v2 (`protoarc-tree`, feature `mmap-protected-slab`):**
  Renamed from `MmapSealedStore` / `SealedProvider` (with `#[deprecated]` aliases and `mmap-sealed`
  feature alias preserved for 0.5 compatibility). Adds `active.wal` crash-safe WAL, `PASG`
  `global.idx` fast reopen, online `ReadGuard`-safe slab compaction, and projected manifest export
  (`export_projected_manifest`).
- **Bounded-memory cross-provider `transfer` (`protoarc-tree`):** `export_manifests` and
  `export_manifests_into_bulk` stream missing DAG closures across independent providers with
  `contains_many` deduplication and atomic final manifest publication.
- **`AlgorithmId::KECCAK256` (`3`):** Added alongside `SHA-256` (`1`) and `BLAKE3` (`2`).

### Speculative Branching, Lazy `MerkleMap` & Dehydration Optimizations
- **`CasArena`, `ForkHandle`, `PromotionPin`, and `EpochScope` (`protoarc-tree`):**
  Slab-backed speculative CAS arena with explicit `max_live_bytes` budget, atomic rollback on
  `CasError::BudgetExceeded`, fail-closed `CasError::MissingColdChild`, zero-allocation
  `BorrowedBlock` promotion into persistent `WriteTransaction`s, and $O(\text{slabs})$ round
  teardown via `EpochScope`.
- **Lazy `MerkleMap` cold loading (`protoarc-tree`, `protoarc-priv#8`):** `MapRoot::ColdRoot` +
  `MapTree::Cold(TreeHash)` defer `PA3X`/`PA3B` node reads until accessed (`1` store read on
  `ProtoArc::from_cold_with`; $O(\log_{16} N)$ reads on single-key `hydrate_path_with`), plus
  direct incremental `CasArena` map dehydration without temporary `MemStore` rewrites.
- **Cached-leaf dehydration short-circuit (`protoarc-tree`, `protoarc-priv#10`):**
  `ProtoNode::cached_leaf_digests_for(alg_id)` avoids re-hashing untouched chunked `Bytes`/`String`
  fields during dehydration, keeping partial-edit latency flat (`~8.7–9.5 µs`) across
  `256 B – 64 KiB` record sizes.
- **Direct `Persistent -> Radix16V1 ProtoNode` codegen (`protoarc-codegen`):** Eliminates
  intermediate wire encode/decode round-trips when materializing `Radix16V1` trees.

### Ordered & Multidimensional Indexing
- **1D `OrderedProtoMap` (`protoarc-tree`):** Canonical `PA3B`-backed ordered map (`u64`, `i64`,
  composite `(ts, seq)` keys) supporting range, prefix, predecessor/successor queries and
  verifiable `OrderedRangeProof`s.
- **2D–4D Morton (Z-order) maps (`protoarc-tree`):** `OrderedKey::from_morton` /
  `from_morton_with_tie`, bounded-range `query_morton_box`, `MortonQueryStats`, and verifiable
  `MortonBoxProof`s reusing canonical `PA3B` blocks and native `OrderedReader`s.
- **Transitive `SnapshotOrderedView` + `LayeredOrderedView` (`protoarc-tree`):** Composes
  in-memory speculative fork deltas transparently over either native `OrderedReader` B-trees
  (`Redb`, `SQLite`, `Fjall`) or lazy `ColdOrderedView` `PA3B` blocks (`ProtectedSlabProvider`,
  `MemProvider`), with blanket `SpatialIndexView<D>`.

### Mask Algebra & `WatchSet`
- **Generic `MaskTree<A>` (`protoarc-tree`, `protoarc-priv#9`, `protoarc-priv#11`):**
  Four-bucket structural field trie (`whole`, `indices`, coalesced `index_ranges`, `keys`) over
  `MaskAnnotation` (commutative monoid) and `MaskGroup` (abelian group: `i8`, `i64`, `isize`,
  `ZSet<T>`), with exact `add`, `subtract`, and region restriction (`intersect(&RegionMask)`,
  `difference(&RegionMask)`, `is_subset`, `is_disjoint`).
- **Canonical Möbius-inversion `RegionMask` (`MaskTree<i8>`):** Exact Boolean lattice
  (`union`, `intersect`, `difference`, `symmetric_difference`, `complement`, `is_subset`,
  `is_disjoint`, `contains`) with canonical single-index normalization across all mutation paths,
  verified exhaustively across all 65,536 pairs of a 256-region universe and 10,000 randomized
  oracle cases (`crates/protoarc-tree/tests/mask_tree_proof.rs`).
- **`WatchSet` refactored onto `MaskTree<ZSet<WatchId>>`:** Fixes missed ancestor whole-field
  replacement matches (`0` false negatives / `0` false positives across 2,000 randomized sequences).

### Formal Models, Documentation & Benchmarks
- **Four TLC-verified TLA+ specifications (`proofs/tla/`):**
  `ProtoArcStorageLifecycle.tla`, `ProtoArcCasArena.tla`, `ProtoArcSealedWalPasg.tla`, and
  `ProtoArcOrderedIndex.tla` — each paired with positive safety configs and negative bug-injection
  configs verified by TLC.
- **Developer Guide (`docs/protoarc-05-guide.md`):** Provider selection, Holds/reclamation,
  `transfer`, `CasArena`/`EpochScope`, and index modality selection guide.
- **Unified Benchmark & Conformance Suite (`bench/protoarc-05-suite` + `bench/protoarc-paper-bench`):**
  Canonical TOML configs (`canon_small.toml`, `canon_medium.toml`), 13-check Protobuf
  compatibility matrix + 4-engine tamper gate, matched 4,096-branch isolation vs. `Flat Clone`
  and `Bare HAMT (rpds)`, write-amplification vs. CPU crossover, edit complexity decomposition,
  $O(1)$ cut-depth invariance, $O(\log_{16} N)$ collection scaling, `Flat 4-Plane Split` cohort
  comparison, and `shared_parent` vs. `independent_parent` multi-thread `Arc` contention sweep.

### Deprecations & Compatibility Notes
- Workspace MSRV bumped from `1.88` to `1.90` (`redb 4.6`, `fjall 3.1`, `rusqlite 0.44`).
- `MmapSealedStore` → `MmapProtectedSlab`, `SealedProvider` → `ProtectedSlabProvider`,
  `SealedStoreError::SealFailed` → `ProtectedSlabError::ProtectFailed`, and Cargo feature
  `mmap-sealed` → `mmap-protected-slab` (`#[deprecated]` compatibility aliases retained in 0.5.0).
- `MerkleMap::collect_entries()` panics if called on an unhydrated cold map; callers working on
  potentially cold maps should hydrate via `hydrate_all` or use `collect_entries_checked()`.
- `copy.bara.sky` updated to include `CHANGELOG.md` and `examples/**` in `PUBLIC_FILES`.

## [0.4.1] - 2026-12-19
- PoE hardening, Copybara public-mirror sync, and `PARC3 v2` (`Radix16V1`) paper ablations.

## [0.4.0] - 2026-12-18
- Initial `PARC3 v2` (`Radix16V1`), `PFD1` field deltas, planar cuts, `CutBoundDerivedIndex`,
  `EpochSaltKey`, and Lean 4 disclosure specification (`proofs/ProtoArcDisclosure.lean`).
