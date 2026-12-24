# Changelog

All notable changes to `protoarc` are documented in this file.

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
