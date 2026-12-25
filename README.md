<p align="center">
  <img src="docs/assets/protoarc-logo-pure-arc.jpg" alt="protoarc — Verifiable Structural Sharing for Versioned Protocol Buffers" width="280" />
</p>

<p align="center">
  <strong>Descriptor-compiled, verifiable, structurally shared Protocol Buffers in Rust: PFD1/PFD2 deltas, COW trees, PARC3 v2 commitments, pluggable storage providers, ByteRange proofs, open MaskTree algebras, and region-hash singleflight memoization.</strong>
</p>

<p align="center">
  <a href="docs/README.md">Docs Index</a> &middot;
  <a href="docs/protoarc-07-algebra-spec.md">0.7 Algebra &amp; Disclosure Spec</a> &middot;
  <a href="docs/protoarc-07-guide.md">0.7 Developer Guide</a> &middot;
  <a href="crates/protoarc-view/README.md">protoarc-view</a> &middot;
  <a href="crates/protoarc-rule/SPEC.md">PARC3 Grammar</a> &middot;
  <a href="CHANGELOG.md">Changelog</a> &middot;
  <a href="proofs/ProtoArcDisclosure.lean">Lean 4</a> &middot;
  <a href="proofs/tla/README.md">TLA+</a> &middot;
  <a href="LICENSE">MIT / Apache-2.0</a>
</p>

---

**`protoarc` `v0.7.1`** is a descriptor-driven Rust *information* compiler (`protoarc-codegen`), structural-sharing runtime (`protoarc-tree`), pluggable storage layer (`Redb`, `SQLite`, `Fjall`, `ProtectedSlabProvider`), traced view/lens library (`protoarc-view`), and algebraic mask engine built alongside [`buffa`](https://github.com/anthropics/buffa) (`#![no_std]`-clean `protoarc-rule`; zero `prost` or prover dependencies in core).

Its design follows a single thesis: **the cost of maintaining, storing, selectively disclosing, and proving computations over structured data is governed by how explicitly the representation exposes unchanged substructure.** Rather than locking every workload into stateless flat buffers or mandatory per-write Merkle trees, `protoarc` decouples four orthogonal principles — *version everything; propagate what changes; share what makes sense and is permitted; prove what matters*.

---

## What's New in `v0.7.1`

- **Canonical `ProtoArc::region_hash` & Singleflight `DerivedCache<V>` (`0.7.1`):**
  Compute deterministic `TAG_REGION_HASH` digests over arbitrary `RegionMask` projections (`region_hash`, `region_hash_hydrating`) honoring the Frame Law and Hot-vs-Cold parity ($O(1)$ on `RegionMask::all()` and fully-covered cold boundaries, reading zero disjoint siblings). Pair with thread-safe `&self` singleflight `DerivedCache::memoize_for_mask*` (`(Mutex, Condvar)` coalescing with panic-safe RAII guards) for deterministic fork recombination (`15.6×` concurrent speedup across 16 threads; `0.90 µs` hit).
- **`ByteRange` Paths, Proofs & `Radix16V1` `FieldProof` (`0.7.0`):**
  Half-open `[start, end)` and open-ended `[start, ∞)` byte slices compose cleanly with `FieldPath` (`FieldPathElement` field 13), `MaskTree<A>`, `RegionMask`, and `FieldByteRangeProof` across SHA-256, BLAKE3, and Keccak-256, alongside `O(log_16 N)` `Radix16V1` inclusion and absence proofs and fail-closed `ByteRangeNotSupported` guards on whole-value surfaces.
- **Canonical `PatchTree` (`PFD2`), Sublinear `FunctorDemand` & `crates/protoarc-view` (`0.7.0`):**
  Overlap-free `PatchTree` (`PFD2`) with sequential composition and exact inverses, `MaskTree<ZSet<DerivationId>>`-indexed `FunctorDemand` (`1.39 µs` vs `5.64 s` linear scan at 4,096 consumers for one dirty map key), cut-pinned `DerivedCache`, vectorized `masked_map_fixed_bytes`, quantitative 3-region disclosure auditing (`Carrier` / `Read` / `Opened` / `Collateral`), and first-class `crates/protoarc-view` (`http`, `form`, `base64`, `rlp`, `ssz`, `json`, `celestia`).
- **Cold-Byte Hydration, Custom-Threshold GC Safety & `#![no_std]` Proof `serde` (`0.7.1`):**
  Completed `ColdBytes`/`ColdString` hydration inside `hydrate_region`, hardened `extract_protoarc_children` and cold hydration for `MapScheme::Radix16V1 { threshold: 0 }` and mixed thresholds, and added optional `#![no_std]` + `alloc` `serde` derives on `protoarc-rule` proof and update-witness types.
- **Open 4-Class `MaskTree<A>` Algebra & Zero-Heap `PASG` v2 Slabs (`0.6.x`):**
  Schema-driven `CommutativeMonoid`, `JoinSemilattice`, `Lattice`, and `AbelianGroup` annotations (`proto/protoarc/mask_algebra.proto`), `CommittedMaskTree`, `HydrationDemand`, regional Holds, and zero-heap `PROT_READ` mmapped `PASG` v2 slab indices.

See [`docs/protoarc-07-algebra-spec.md`](docs/protoarc-07-algebra-spec.md), [`docs/protoarc-07-guide.md`](docs/protoarc-07-guide.md), and [`crates/protoarc-view/README.md`](crates/protoarc-view/README.md) for the formal specification and developer recipes.

---

## Core Capabilities

| Profile / Layer | Mechanism | Target Boundary |
|---|---|---|
| **Plain `buffa`** | Flat Protobuf encode/decode | One-shot stateless read-and-discard (use `buffa` directly!) |
| **`Flat PFD1` / `PFD2`** | `FieldDeltaV1` / `PatchTree` (`PFD2`) deltas | Single-head incremental replication (`59 B` deltas on `389 KiB` records) |
| **`Versioned COW`** | `ProtoArc` `Arc` structural sharing, zero hashing | High-density speculative branching & local history |
| **`Committed` / `CasArena`** | Lazy / winner `PARC3 v2` (`Radix16V1`) + `EpochScope` | Consensus forks, search rollouts, $O(\text{slabs})$ round teardown |
| **`Witnessable` + `StorageProvider`** | Eager `PARC3 v2`, `Redb` / `SQLite` / `Fjall` / `ProtectedSlabProvider`, `Hold`s, lazy `MerkleMap`, 1D ordered & 2D–4D Morton proofs, `ByteRange` proofs | Multi-audience selective disclosure, durable Hosts, verifiable range/spatial queries |
| **`Provable` (3 zkVMs)** | `#![no_std]` `protoarc-rule` (`--features serde`) on **RISC Zero**, **Open Magnetar** (`provable-120`), and **Lattice Jolt Whiteout** (PQ+ZK hiding) | Verifiable integrity & confidential compliance |

---

## Verified `v0.7.1` Performance & Trade-Offs (Isolated Sole-Tenant Ice Lake)

Direct release measurements on dedicated sole-tenant GCP Ice Lake (`n2-node-128-864`, NUMA-0 pinned, single-source-of-truth `bench/paper_cohorts.toml`, zero analytical extrapolations, 100% output parity verified across all arms):

| Workload | Baseline | `protoarc` `v0.7.1` | Takeaway & Trade-Off |
|---|---|---|---|
| **4,096 live branches (`nested-scalar-edit`, `50.4 KiB` records)** | `Flat Clone`: `1,150 µs` · `13,072 KiB/br`<br>`Bare HAMT (rpds)`: `7.1 µs` · `51.8 KiB/br` | **`ProtoArc COW`**: **`0.85 µs`** · **`2.22 KiB/br`**<br>**`CasArena+Epoch`**: `18.3 µs` · **`1.11 KiB/br`** | **`23.3×–46.7×` higher fork density** than `Bare HAMT (rpds)` via sub-record sharing. *(On full-random replacement, matches `rpds` at `~52 KiB/br`.)* |
| **Unified ABCI forks (`1.39 GB` on-disk state, `2 GiB` cap, 80% overlap)** | `Flat Clone`: `263` OOM (`5,919 KiB/br`)<br>`Opaque IAVL+`: `2,067` OOM (`816 KiB/br`)<br>`Opaque QMDB`: `4,498` OOM (`376 KiB/br`) | **`ProtoArc · Sealed Slab`**: **`16,384` cap, 0 OOM** (`36.1 KiB/br`, **`29,010 Forks/GiB`**, `31/55 µs` call, **`253 µs`** 4-blk reorg) | **`10.4×`** QMDB, **`22.6×`** IAVL+, **`163.7×`** Flat Clone fork density. *(QMDB uses less total RAM below `~1,800` forks due to lower base RSS.)* |
| **Unified EVM forks (`16k` accounts, 64 concurrent forks)** | `revm CacheDB`: `164.75 ms` wall · `5,297 KiB/br` (`198 Forks/GiB`) | **`ProtoArc · Sealed Slab`**: **`15.27 ms`** wall (**`10.8×`** faster) · **`21.0 KiB/br`** (**`49,942 Forks/GiB`**) | **`251.9×`** higher fork density than `revm CacheDB` (`19/39 µs` call, `191/869 µs` fork, `871 µs` reopen). |
| **Write-amp & CPU crossover (`64 KiB` record, 8 B edit)** | `Opaque Merkle KV`: `66,793 B` · `56.6 µs` | **`ProtoArc`**: **`1,442 B`** · **`14.2 µs`** | **`46.3×` fewer bytes** and **`3.99×` faster CPU** at `64 KiB`. *(Bytes cross over at `~512 B`, CPU crosses over at `~12 KiB`; below `4 KiB`, opaque KV is faster on CPU.)* |
| **Single-key ZK (`K = 4,096`, cold-slab `hydrate_region`, 21/21 tamper canaries)** | RISC Zero: `65.70 s`<br>Open Magnetar: `70.06 s` (`32.3 GiB`)<br>Jolt Whiteout (PQ+ZK): `4.25 s` | **RISC Zero**: **`14.02 s`** (`4.69×`)<br>**Open Magnetar**: **`1.41 s`** (**`49.6×`**, `695 MiB`)<br>**Jolt Whiteout**: **`1.08 s`** (`3.91×`) | Cold-slab `hydrate_region` reads `8` blocks (`43–55 µs`); crosses over at `K = 64` (Magnetar), `K = 256` (Whiteout), `K = 1,024` (RISC Zero). |
| **Private cohort ZK (`K = 256`, verifiable negative + derived index)** | `Unindexed Negative`: `149.05 s` (R0) / `34.81 s` (Mag) / `4.30 s` (WO) | **`Indexed Negative (Query)`**: **`14.06 s`** R0 (`10.6×`) / **`1.38 s`** Mag (`25.3×`) / **`1.11 s`** WO (`3.89×`)<br>**`Derived Index Update`**: `24.85 s` / `2.38 s` / `1.24 s` | Proves both index construction (`Per-Write`) and `O(log_16 K)` absence (`Query`); breaks even at **`Q = 1` single query** on all 3 provers. |

---

## Quick Start

### 1. Forking, Cold Dehydration, Selective Hydration & Merkle Proofs

```rust
use std::collections::BTreeMap;
use protoarc::{
    EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue, MemStore, NodeRef,
    ProtoArc, ProtoNode, RedactionMode, Scalar, verify_proof,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut shipping = BTreeMap::new();
    shipping.insert(1, FieldValue::string("123 Main St"));
    shipping.insert(2, FieldValue::Scalar(Scalar::Uint32(94107)));

    let mut billing = BTreeMap::new();
    billing.insert(1, FieldValue::Scalar(Scalar::Int64(50_000)));

    let mut root_fields = BTreeMap::new();
    root_fields.insert(1, FieldValue::string("ORD-200"));
    root_fields.insert(2, FieldValue::Message(NodeRef::hot(ProtoNode::new(RedactionMode::None, shipping, vec![]))));
    root_fields.insert(3, FieldValue::Message(NodeRef::hot(ProtoNode::new(RedactionMode::None, billing, vec![]))));

    let v1 = ProtoArc::new(RedactionMode::None, root_fields, vec![]);

    // O(depth) copy-on-write fork: mutates shipping.zip ([2, 2]) while sharing `billing` by Arc.
    let zip_path = FieldPath::fields(&[2, 2]);
    let diff = FieldDiff::new(vec![FieldEdit {
        path: zip_path.clone(),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Uint32(98101))),
    }]);
    let v2 = v1.fork(&diff)?;
    assert_ne!(v1.tree_hash(), v2.tree_hash());

    // Emit and verify a self-contained #![no_std]-verifiable Merkle inclusion proof.
    let proof = v2.prove(&zip_path)?;
    assert!(verify_proof(v2.tree_hash(), &proof, RedactionMode::None));

    // Dehydrate v2 into a content-addressed store, then hydrate ONLY path [2, 2] from cold storage.
    let store = MemStore::new();
    let committed_root = v2.dehydrate(&store)?;
    let cold = ProtoArc::from_cold(committed_root, &store, RedactionMode::None)?;
    let partial = cold.hydrate_path(&zip_path, &store)?;
    assert_eq!(partial.tree_hash(), committed_root);
    Ok(())
}
```

### 2. Canonical `RegionMask` & `MaskTree<A>` Algebra

```rust
use protoarc_tree::{FieldPath, MaskTree, RegionMask, ZSet};

let patient = RegionMask::from_path(&FieldPath::fields(&[1]));
let address = RegionMask::from_path(&FieldPath::fields(&[1, 4]));

// Canonical Mobius difference: `patient \ patient.address`
let disclosable = patient.difference(&address);
assert!(disclosable.contains(&FieldPath::fields(&[1, 2])));
assert!(!disclosable.contains(&FieldPath::fields(&[1, 4])));

// Abelian-group weighted MaskTree restricted to a RegionMask
let mut demand: MaskTree<ZSet<u64>> = MaskTree::new();
demand.insert(&FieldPath::fields(&[1]), ZSet::singleton(42, 1));
let restricted = demand.intersect(&disclosable);
assert_eq!(restricted.effective_at(&FieldPath::fields(&[1, 2])).weight(&42), 1);
assert_eq!(restricted.effective_at(&FieldPath::fields(&[1, 4])).weight(&42), 0);
```

### 3. Selective Disclosure (`select`, `drop`, and `apply`)

`ProtoArc::select(paths)`, `drop(paths)`, and `apply(&Mask { select, drop })` project an arc in one pass across wildcards (`[*]`) and index ranges (`[lo..hi)`), hydrating `Cold` subtrees on demand via `*_hydrating`:

| Mode | Withheld value becomes | Resulting root | Lists |
|---|---|---|---|
| `NONE` (`PA3M`) | Physically omitted | Projected `Selection` root (invariant across hidden edits) | Original indices with placeholders before last kept item |
| `PLAIN_HASH` (`PH3M`) | Typed digest stub (`0x11 \|\| kind \|\| value_digest`) | **Unchanged canonical root** | Original length preserved; stubs at hidden indices |
| `SALTED_HASH` (`PHS3`) | Per-leaf salted stub (`EpochSaltKey`) | Root-preserving & hiding against low-entropy guessing | Original length preserved; salted stubs |

---

## Workspace Architecture

`protoarc` enforces strict bottom-up crate layering (`cargo test --test layering_invariants`) and `#![forbid(unsafe_code)]` across pure-Rust crates (confining `unsafe` strictly to optional `mmap` slabs):

| Crate / Path | Role |
|---|---|
| **`protoarc`** (root) | Facade re-exporting `protoarc-rule`, `protoarc-tree`, and `protoarc-wire`. |
| **`crates/protoarc-rule`** | `#![no_std]` (`alloc` optional; `sha2`, `sha3`, `blake3`). `NodeView<D>`, `PA3*`/`PH3*` codecs, `PARC3` v1/v2, `AlgorithmId::{SHA256, BLAKE3, KECCAK256}`, `#![no_std]` Merkle/range/Morton verifiers, normative [`SPEC.md`](crates/protoarc-rule/SPEC.md). |
| **`crates/protoarc-tree`** | Zero-`buffa` COW `ProtoArc`, `FieldDeltaV1`, lazy `MerkleMap` (`Radix16V1`), `StorageProvider` + `MemProvider` + `ProtectedSlabProvider` (`MmapProtectedSlab` v2 WAL/PASG/compaction), `CasArena` / `EpochScope`, `OrderedProtoMap` + 2D–4D Morton maps + transitive views, `MaskTree<A>` / `RegionMask` / `WatchSet`, and `transfer`. |
| **`crates/protoarc-store-redb`** | `#![forbid(unsafe_code)]` single-file ACID B-tree `StorageProvider` + native `OrderedReader` / `OrderedWriter` + `BulkIngestWriter`. |
| **`crates/protoarc-store-sqlite`** | `#![forbid(unsafe_code)]` bundled SQLite WAL `StorageProvider` + MVCC snapshots + native `OrderedReader` / `OrderedWriter`. |
| **`crates/protoarc-store-fjall`** | `#![forbid(unsafe_code)]` pure-Rust LSM `StorageProvider` + MVCC snapshots + native `OrderedReader` / `OrderedWriter`. |
| **`crates/protoarc-view`** | `#![forbid(unsafe_code)]` composable provenance-traced views & lenses over `Bytes` (`InTree`, `Pages`, `Derived`) for `http`, `form`, `base64`, `rlp`, `ssz`, `json`, and `celestia` — see [`crates/protoarc-view/README.md`](crates/protoarc-view/README.md). |
| **`crates/protoarc-wire`** | `buffa 0.9.2` wire interop (`CompiledSchema`, `EncodingScheme`s, `root_from_wire`, `protoarc.FieldPath` / `Mask`). |
| **`crates/protoarc-codegen`** | Descriptor-driven v0.5 compiler emitting `PFD1`, persistent COW, and direct `Radix16V1` Merkle wrappers over `buffa`. |
| **`crates/protoarc-sim`** | Deterministic simulation canaries and randomized differential state-machine checks. |
| **`proto/protoarc/`** | Owned `edition = "2023"` schemas: `path.proto` (`FieldSieveOptions = 50401`) and `0.6` draft `mask_algebra.proto` (`FieldAlgebraOptions = 50402`, `CommittedMaskTree`). |
| **`proofs/`** | Lean 4 disclosure proof ([`ProtoArcDisclosure.lean`](proofs/ProtoArcDisclosure.lean)) and 4 TLC-verified TLA+ safety models ([`proofs/tla/`](proofs/tla/README.md)). |
| **`bench/`** | Unified 0.5 benchmark & conformance suite (`protoarc-05-suite`) and standalone paper suite (`protoarc-paper-bench`). |

---

## Running Tests, Benchmarks & Proofs

```bash
# Full workspace checks & tests (all features, MSRV 1.90)
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features

# Unified 0.5 benchmark & compatibility suite (compat + 5-engine storage + 4,096 branches + crossover)
cargo run --release --manifest-path bench/protoarc-05-suite/Cargo.toml -- \
  --config bench/protoarc-05-suite/configs/canon_medium.toml --track all

# Paper reviewer ablation suite (16k cohort vs Flat 4-Plane, T=1..16 Arc contention, 100 MiB x 4,096)
cargo run --release --manifest-path bench/protoarc-paper-bench/Cargo.toml -- \
  --cases bench/protoarc-paper-bench/cases/r6_review_cases.json

# Lean 4 formal disclosure check
lean proofs/ProtoArcDisclosure.lean
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([`LICENSE`](LICENSE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
