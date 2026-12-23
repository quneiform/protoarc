# Changelog

All notable changes to `protoarc` are documented in this file.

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
