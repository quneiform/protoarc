# ProtoArc 0.5 Developer Guide

ProtoArc 0.5 adds pluggable physical storage, unified Hold-based retention and closed-index
reclamation, bounded-memory cross-provider streaming, a speculative copy-on-write `CasArena`
with O(slabs) `EpochScope` teardown, `MmapProtectedSlab` v2 (`active.wal`, `PASG` `global.idx`,
online `ReadGuard`-safe slab compaction), ordered 1D maps with verifiable range proofs, and
`AlgorithmId::KECCAK256` (`3`) — while preserving 100% v0.4 `PARC3` root compatibility
(`inline_bytes_threshold = 256, chunk_size = 4096, arity = 4`).

---

## 1. Choosing a Storage Provider

All providers implement the same `protoarc_tree::StorageProvider` interface and pass the shared
`protoarc_tree::conformance::run_storage_provider_conformance` suite (feature `conformance`):

| Provider | Crate / Feature | Best For | Durability & Reclamation |
|---|---|---|---|
| **`MemProvider`** | `protoarc-tree` (default, `#![forbid(unsafe_code)]`) | Unit tests, ephemeral simulations, volatile Frontiers | In-memory `Buffered` / `Synced` watermark (`simulate_crash_reopen`), instant closed-index GC |
| **`RedbProvider`** | `protoarc-store-redb` (`#![forbid(unsafe_code)]`) | Mutable durable Hosts, single-file `store.redb`, frequent updates & range scans | Shadow-paged ACID COW B-tree (`Durability::None` / `Immediate`), zero-copy `RedbBlockGuard`, in-place page reuse, native `OrderedReader` / `OrderedWriter` |
| **`SqliteProvider`** | `protoarc-store-sqlite` (`#![forbid(unsafe_code)]`, bundled `rusqlite`) | Universal WAL B-tree baseline, single-file `store.sqlite`, edge/desktop Hosts, SQL inspection | WAL B-tree (`synchronous=FULL`, `fullfsync=ON`), MVCC WAL read snapshots, buffered group commits, native `OrderedReader` / `OrderedWriter` |
| **`FjallProvider`** | `protoarc-store-fjall` (`#![forbid(unsafe_code)]`, pure-Rust `fjall`) | Write-heavy / fast-GC LSM workloads, LZ4 compression, background compaction | Pure-Rust LSM-tree (`PersistMode::SyncAll`), zero-copy `UserValue` guards, MVCC snapshots, native `OrderedReader` / `OrderedWriter` |
| **`ProtectedSlabProvider`** | `protoarc-tree` (`mmap-protected-slab`) | Large immutable histories, archival stores, zero-copy `PROT_READ` reads | `0444` `mmap` slabs (`FrozenLeaf`), `active.wal` (`sync_active()`), `PASG` `global.idx` fast reopen, online `ReadGuard`-safe slab compaction |
| **Custom (`whateverdb`)** | External crate | RocksDB, SQLite, Spanner, remote CAS/DA | Implement `StorageProvider` + `ConformanceHarness` (~15 lines) and run `run_storage_provider_conformance` |

### Strict Containment Rule
Providers own **only** physical storage (`BLOCKS`, `MANIFESTS`, `EDGES`, optional `ORDERED_IDX`).
Higher layers (such as Qune's resident Host) express all durable domain state as ProtoArc trees
anchored in `PublishedManifest` (`pinned_roots` + `delivery_roots`) and never depend on bespoke
database tables.

---

## 2. Holds, Manifests, and Reclamation

Reachability protection is unified under two explicit Holds plus physical read guards:

| Mechanism | Lifetime | Protects |
|---|---|---|
| **`SnapshotView`** (volatile Hold) | Until dropped (lost on crash) | Logical DAG closure of all manifests visible at snapshot creation (even when idle) |
| **`PublishedManifest::pinned_roots`** (durable Hold) | Across restarts until superseded | Authoritative historical state roots |
| **`PublishedManifest::delivery_roots`** (durable Hold) | Across restarts until acknowledged | Pending cross-Frontier / outbox delivery DAGs (survive crash + compaction) |
| **`FrozenLeaf` / `RedbBlockGuard`** (`ReadGuard`) | Scope of borrow | Physical page / `mmap` validity (defers slab `unlink` until dropped) |

- **Closed-index GC:** `reclaim_unreachable` atomically removes all unreachable blocks from the
  logical index so unreachable parent blocks never survive as zombies whose children were deleted.
- **Fail-closed `BlockWriter::try_retain`:** defaults to `Ok(false)`. Short-circuiting dehydration
  is permitted only when an enclosing downward-closed Hold guarantees full transitive reachability.
- **Durability watermark (`SyncMode`):** `Buffered` commits atomically in memory (fast group
  commits); `Synced` flushes to durable storage before returning. A crash recovers strictly the
  last `Synced` generation.
- **Integrity (`VerifyMode`):** choose `TrustedMetadata` (fast reopen), `OnRead` (verify every
  block digest on read), or `FullScan` (verify all live blocks immediately).

---

## 3. Moving Data Across Independent Providers (`transfer`)

Local forks and checkpoints cost O(top-level roots) inside one provider. Use
`protoarc_tree::transfer` strictly when moving closures between **independent** providers:

- `export_manifests(&src, &dst, &TransferOptions { max_batch_blocks, max_batch_bytes, .. })`:
  streams missing blocks in bounded-memory batches (skipping existing blocks via
  `dst.contains_many`) and publishes all manifests (including `delivery_roots`) strictly in the
  final atomic commit. An interrupted export leaves zero partial manifests in `dst` and resumes
  cleanly.
- `export_manifests_into_bulk(&src, &dst_snap, bulk_writer, &opts)`: streams straight into a
  single-transaction `BulkIngestWriter` (e.g., `RedbProvider::begin_bulk_ingest`).

---

## 4. Speculative Branching (`CasArena`, `ForkHandle`, `EpochScope`)

For high-density speculative workloads (consensus forks, search rollouts, Achron scenarios) that
should not write uncommitted blocks to disk:

1. Create `Arc<CasArena>` (default safe `VecSlabBacking`, or custom `CasSlabBacking`) with an
   explicit `max_live_bytes` budget.
2. Open a `ForkHandle` pinned to a persistent `Arc<S: SnapshotView>` (`base_hold`):
   - `fork.dehydrate(&arc, &alg)` installs missing blocks bottom-up with single unified `ref_count`,
     verifies every `Cold` child (`CasError::MissingColdChild`), and rolls back all staged slots
     atomically on error (`CasError::BudgetExceeded`).
   - Forks share common subtrees across branches automatically (`try_retain` deduplication) and
     never inherit a parent's `delivery_roots`.
3. Promote a winner concurrently with `let pin = fork.begin_promote()?;`:
   - Even if `fork` is discarded immediately, `PromotionPin` holds all winning slots until
     `pin.promote_into(&mut write_tx)` streams zero-allocation `BorrowedBlock` slices straight from
     arena slabs into the persistent `WriteTransaction`.
4. For round-scoped speculation (consensus heights, search generations), use `arena.begin_epoch()`:
   - Epoch slots cannot escape to outside forks (`(epoch, hash)` index isolation).
   - Promote the winner via `promote_winner_to_tx` or `promote_winner_to_arena`, then call
     `epoch.finish()` to recycle all losing slabs in O(slabs).

---

## 5. Choosing an Index Modality (1D Ordered Maps vs. Morton Maps vs. Bloom vs. Derived Indexes)

ProtoArc 0.5 separates **exact 1D ordered indexing**, **multidimensional Morton (Z-order) maps**,
**derived exact predicate indexes**, and **probabilistic Bloom pruning** — they serve distinct
workloads and are always **explicitly requested by the caller**, never silently turned on for
every field:

| Modality | How Requested | Query Shape | False Positives? | Verifiable Proof |
|---|---|---|---|---|
| **`MerkleMap` (`Radix16V1`)** | Default promoted protobuf `map<K, V>` | Point lookup (`get`), key inclusion/absence | No (exact) | `KeyedMapInclusionProof` / `KeyedMapAbsenceProof` |
| **1D `OrderedProtoMap`** (`0.5.6`) | Caller constructs `OrderedProtoMap` with `OrderedKey` (`u64`, `i64`, `(ts, seq)`) | 1D range, prefix, `lower_bound`, `upper_bound`, `predecessor`, `successor` | No (exact) | `OrderedRangeProof` (inclusion + completeness against canonical `PA3B` root) |
| **2D–4D Morton Map** (`0.5.6`, `morton`) | Caller encodes keys via `OrderedKey::from_morton` / `from_morton_with_tie` and queries with `query_morton_box(view, &MortonBox, max_ranges)` | Multidimensional bounding boxes (`(time, price)`, `(venue, time, delta)`) over `OrderedProtoMap` or `OrderedReader` | No (exact post-filter; `MortonQueryStats` reports `false_positive_scans` traded against `max_ranges`) | `MortonBoxProof` (`OrderedProtoMap::prove_morton_box` + `verify_morton_box_proof`) |
| **Native `OrderedReader` / `OrderedWriter`** (`0.5.6`, Layout 3) | Discovered generically via `SnapshotView::as_ordered_reader()` and `WriteTransaction::as_ordered_writer()`; `OrderedDelta::commit_into_tx` updates canonical `PA3B` blocks + native B-tree + root watermark atomically | Same 1D or Morton queries without double tree navigation, MVCC snapshot-isolated | No (exact; cryptographically matched via `ordered_index_root(index) == expected_root`) | Canonical `OrderedProtoMap` root remains authoritative |
| **Transitive `SnapshotOrderedView` + `LayeredOrderedView`** (`0.5.6`) | `SnapshotOrderedView::open(snap, index, root, ..)` + stackable `LayeredOrderedView::new(&base, &delta)` (plus blanket `SpatialIndexView<D>`) | Crosses in-memory speculative fork deltas (inserts/overwrites/tombstones) + backing store (`RedbSnapshot` native B-tree OR lazy `ColdOrderedView` over `ProtectedSlabSnapshot` / `MemSnapshot` `PA3B` blocks) | No (exact) | Proves committed cuts from canonical `PA3B` blocks |
| **Exact `DerivedIndexFrontier`** (Qune / Track B) | Declared as a derived Frontier / `CutBoundDerivedIndex` | Multi-predicate exact cohort filtering (worst-case deterministic ZK $O(\log_{16} K)$) | No (exact) | Inclusion / absence proof over exact derived index |
| **`PA3B` Bloom spines** (Track B research) | Opt-in probabilistic pruning hint (not yet frozen) | Average-case unordered membership pruning | **Yes** (cannot guarantee worst-case uniform ZK execution) | Requires fallback descent on false positives |

### When to Pick Morton Maps vs. 1D Ordered Composite Keys

Morton (Z-order) maps reuse the exact same `OrderedProtoMap` (`PA3B`) blocks, `OrderedRangeProof`,
and native `RedbSnapshot` `OrderedReader` — no extra wire format or storage tables. Choose based
on query shape (verified in `crates/protoarc-store-redb/tests/morton_maps.rs`):

| Workload Case | Recommended Keying | Behavior & Why |
|---|---|---|
| **Balanced 2D–3D boxes** (e.g. `time in [t0..t1]` AND `price in [p0..p1]`, both axes selective) | **Morton (`OrderedKey::from_morton_with_tie`)** | **Sweet spot:** decomposes into a handful of coalesced Z-ranges (`~4–16`) with minimal/zero false-positive scans, pruning 3×–10×+ more entries than scanning a 1D time-only or price-only index. |
| **Skewed / elongated strips** (e.g. narrow price band across full history) | **1D composite `(price, time)`** if primary; or **Morton with `max_ranges` cap** if secondary | Uncapped Morton fragments thin strips across many Z-order quadrants. Setting `max_ranges` (e.g. `16`–`32`) bounds seeks cleanly while `query_morton_box` post-filters to 100% exact matches and reports `MortonQueryStats::false_positive_scans`. |
| **Pure 1D temporal / ordinal queries** (`time in [t0..t1]`, all prices; `predecessor`, `lower_bound`, `successor`) | **1D `OrderedKey::from_pair_u64(ts, seq)`** | **Always 1 contiguous range, 0 false-positive scans.** Leaving axes unbounded on a Morton map splits across orthogonal quadrants unnecessarily. |
| **Duplicate coordinates** (multiple events at the same `(time, price)`) | **`OrderedKey::from_morton_with_tie([t, p], seq)`** | Appends an 8-byte `u64` tie-breaker suffix; `MortonZRange::range_bounds()` automatically covers both bare (`8 * D`) and suffixed (`8 * D + 8`) keys. |
| **Auditable multi-axis range queries** (light-client / verifiable slices) | **`OrderedProtoMap::prove_morton_box`** | Produces a self-contained `MortonBoxProof` verified against the 32-byte root (`SHA-256`, `BLAKE3`, or `Keccak-256`), rejecting dropped ranges or `Stub` omission. |

---

## 6. Hash Algorithms & Root Compatibility

- Built-in algorithms in `protoarc-rule` (`#![no_std]`, `#![forbid(unsafe_code)]`):
  - `AlgorithmId::SHA256` (`1`) — `Sha256Hasher` / `Sha256Alg`
  - `AlgorithmId::BLAKE3` (`2`) — `Blake3Hasher` / `Blake3Alg`
  - `AlgorithmId::KECCAK256` (`3`) — `Keccak256Hasher` / `Keccak256Alg` (original Keccak `0x01`
    padding; supplies the hash primitive only — Ethereum MPT/RLP stays in the chain layer).
- `provisional_chunk_config()` remains locked at `inline_bytes_threshold: 256, chunk_size: 4096,
  arity: 4` so zero v0.4 `PARC3` roots change.

---

## 7. Supported Post-Quantum zkVM Targets (`protoarc-rule` `#![no_std]`)

`protoarc-rule` (`default-features = false, features = ["alloc"]`) compiles cleanly across all
three evaluated post-quantum RISC-V zkVM backends with zero prover dependencies in core:

| zkVM Backend | Security Model | Hiding (ZK)? | Guest ISA | `K=4,096` Single-Entry (`Radix16V1` vs Flat) | `K=256` Federated Positive (`2B-pos` vs `2A` / `2C`) |
|---|---|---|---|---:|---:|
| **Lattice Jolt Akita** | Lattice PQ (~90-bit est.) | No | `RV64IM` + SHA-256 inline | `374.0 ms` (**`9.24×`** vs flat) | — |
| **Lattice Jolt Whiteout** (`akita,zk`) | Lattice PQ+ZK (~90-bit est.) | **Yes** (`UntrustedAdvice`) | `RV64IM` + SHA-256 inline | `523.7 ms` (**`7.07×`** vs flat) | `552.4 ms` (**`4.63×`** vs `2A`, `1.14×` vs `2C`) |
| **Open Magnetar** (`provable-120`, ePrint 2026/2423) | **120-bit provable** standard-hash PQ (`SHA-256` / `SHA-384`) | No (public input only in v1) | **Strict `RV64I`** (no SHA-256 precompile) | **`765.7 ms`** (**`59.1×`** vs flat; `25.6×` less RSS) | **`687.7 ms`** (**`63.3×`** vs `2A`, **`2.89×`** vs `2C`; `SHA-384`: `1,211.9 ms`) |

Use **Jolt Whiteout** when witnesses contain confidential fields requiring zero-knowledge hiding;
use **Open Magnetar (`provable-120`)** when conservative standard-hash post-quantum integrity
(zero lattices, zero curves) is required.

---

## 8. Formal TLA+ State Machines (`proofs/tla/`)

Every 0.5 state machine is exhaustively verified by TLC with paired negative bug-reproduction
configs:

1. `ProtoArcCasArena.tla` — single `slotRefs`, `baseHold`, generation-safe `SlotId`, fail-closed
   `try_retain`, Cold-child check, `PromotionPin`, `EpochScope` (71.97M states, 0 errors).
2. `ProtoArcStorageLifecycle.tla` — volatile + durable Holds, `delivery_roots` outbox survival,
   closed-index GC, `ReadGuard`-safe unlink, `CrashAndRecover` (26.65M states, 0 errors).
3. `ProtoArcSealedWalPasg.tla` — `active.wal` (`sync_active`), torn-tail recovery, monotonic-stamp
   `PASG` `global.idx`, multi-step physical compaction (65.67M states, 0 errors).
4. `ProtoArcOrderedIndex.tla` — atomic consistency of native `ORDERED_IDX` (`OrderedReader`) vs.
   canonical `OrderedProtoMap` across MVCC snapshots, `Buffered`/`Synced`, and crash recovery
   (61,629 states, 0 errors).
