<p align="center">
  <img src="docs/assets/protoarc-logo-pure-arc.jpg" alt="protoarc — Verifiable Structural Sharing for Versioned Protocol Buffers" width="280" />
</p>

<p align="center">
  <strong>Descriptor-compiled, verifiable, structurally shared Protocol Buffers in Rust: PFD1 field deltas, COW trees, PARC3 v2 commitments, pluggable storage providers, and open MaskTree algebras.</strong>
</p>

<p align="center">
  <a href="docs/README.md">Docs Index</a> &middot;
  <a href="docs/protoarc-06-mask-algebra.md">0.6 Mask Algebra Spec</a> &middot;
  <a href="docs/protoarc-06-guide.md">0.6 Developer Guide</a> &middot;
  <a href="docs/protoarc-05-guide.md">0.5 Developer Guide</a> &middot;
  <a href="crates/protoarc-rule/SPEC.md">PARC3 Grammar</a> &middot;
  <a href="CHANGELOG.md">Changelog</a> &middot;
  <a href="proofs/ProtoArcDisclosure.lean">Lean 4</a> &middot;
  <a href="proofs/tla/README.md">TLA+</a> &middot;
  <a href="LICENSE">MIT / Apache-2.0</a>
</p>

---

**`protoarc` `0.6.0-dev`** *(latest stable release: `v0.5.1`)* is a descriptor-driven Rust *information* compiler (`protoarc-codegen`), structural-sharing runtime (`protoarc-tree`), pluggable storage layer (`Redb`, `SQLite`, `Fjall`, `ProtectedSlabProvider`), and algebraic mask engine built alongside [`buffa`](https://github.com/anthropics/buffa) (`#![no_std]`-clean `protoarc-rule`; zero `prost` or prover dependencies in core).

Its design follows a single thesis: **the cost of maintaining, storing, selectively disclosing, and proving computations over structured data is governed by how explicitly the representation exposes unchanged substructure.** Rather than locking every workload into stateless flat buffers or mandatory per-write Merkle trees, `protoarc` decouples four orthogonal principles — *version everything; propagate what changes; share what makes sense and is permitted; prove what matters*.

---

## What's New in 0.6 (`feat/protoarc-06-mask-algebra`, In Progress)

ProtoArc 0.5 (`v0.5.1`) shipped pluggable `StorageProvider`s, Hold-based retention and closed-index reclamation, `CasArena` + `EpochScope`, lazy `MerkleMap`, cached-leaf dehydration, 1D ordered & 2D–4D Morton maps, Open Magnetar `provable-120` zkVM support, and the verified Rust `MaskTree<A>` + Möbius `RegionMask` engine.

**ProtoArc 0.6** promotes `MaskTree` into an **open, committed, schema-driven algebraic primitive** (`proto/protoarc/mask_algebra.proto`) that indexes both data state and the history of demand, authority, and exposure:

- **Four Fixed Algebraic Classes, Open Operations:** ProtoArc implements the tree mechanics for `CommutativeMonoid`, `JoinSemilattice`, `Lattice`, and `AbelianGroup` while leaving concrete annotation types and pure combiners completely open:
  - **Tier 1 (Declarative `.proto` Product Algebras, Native Speed):** Annotate fields of any `edition = "2023"` Protobuf message with `[(protoarc.algebra).builtin = ADD_I64 | MIN_U64 | MAX_U64 | SET_UNION | BITSET_OR | ZSET_BYTES | ...]` (extension `50402`), automatically routing group fields through Möbius `-1` exclusions and semilattice fields through descriptor positive-expansion.
  - **Tier 2 (Open Digest-Pinned Computations):** Register custom lattices (HyperLogLog, security DAGs, non-linear privacy accountants) via `CustomAlgebraSpec` with schema-driven `(a, b, c)` law verification and canonical deterministic fold order for consensus safety.
- **First-Class `CommittedMaskTree` & Dense Fast Path (`0.6.0`):** Store any `MaskTree` itself as a content-addressed, structurally shared `ProtoArc` with a deterministic `TreeHash`, plus a dense `u64`/`u128` `FieldSlot` bitmask fast path for shallow messages.
- **Demand-Driven Hydration & Regional Holds (`0.6.2`):** `HydrationDemand` (`MaskTree<i64>`) computes exact delta fetches (`req \ support(demand)`) and demand-zero evictions (`prev \ next`); regional Holds retain only the reachable block closure under `(Cut, RegionMask)`.
- **Three-Level Exposure Provenance & Qune Admission Integration (`0.6.2`):** Unifies **Path** (`MaskTree<A>`), **Value** (`TreeHash` novelty pruning), and **Version** (`diff_mask(Cut₁, Cut₂) ∩ input_mask` cross-cut differencing suppression) — plus $O(E)$ Qune admission overlap (`[i..∞)` list-shift ranges) and mask-driven partial Thing unpacking (`write_mask ∪ rule_read_masks`).

See [`docs/protoarc-06-mask-algebra.md`](docs/protoarc-06-mask-algebra.md) and [`docs/protoarc-06-guide.md`](docs/protoarc-06-guide.md) for the full design and recipes.

---

## Core Capabilities (Shipped in `v0.5.1`)

| Profile / Layer | Mechanism | Target Boundary |
|---|---|---|
| **Plain `buffa`** | Flat Protobuf encode/decode | One-shot stateless read-and-discard (use `buffa` directly!) |
| **`Flat PFD1`** | `FieldDeltaV1` (`PFD1`) field patches | Single-head incremental replication (`59 B` deltas on `389 KiB` records) |
| **`Versioned COW`** | `ProtoArc` `Arc` structural sharing, zero hashing | High-density speculative branching & local history |
| **`Committed` / `CasArena`** | Lazy / winner `PARC3 v2` (`Radix16V1`) + `EpochScope` | Consensus forks, search rollouts, $O(\text{slabs})$ round teardown |
| **`Witnessable` + `StorageProvider`** | Eager `PARC3 v2`, `Redb` / `SQLite` / `Fjall` / `ProtectedSlabProvider`, `Hold`s, lazy `MerkleMap`, 1D ordered & 2D–4D Morton proofs | Multi-audience selective disclosure, durable Hosts, verifiable range/spatial queries |
| **`Provable` (3 PQ zkVMs)** | `#![no_std]` `protoarc-rule` on **Lattice Jolt Akita**, **Lattice Jolt Whiteout** (PQ+ZK hiding), and **Open Magnetar** (`provable-120` standard-hash RV64I) | Verifiable integrity & confidential compliance |

---

## Verified `v0.5.1` Performance & Trade-Offs (macOS & Linux)

Direct release measurements on Apple M4 Max (`Darwin 27.2.0` APFS `F_FULLFSYNC` and `Linux 7.0.14` aarch64 container-local overlay/ext4 `fsync`; zero analytical extrapolations; 100% output parity verified across all arms):

| Workload | Baseline | `protoarc` `v0.5.1` | Takeaway & Trade-Off |
|---|---|---|---|
| **4,096 live branches (`nested-scalar-edit`, `50.4 KiB` records, mac / Lin)** | `Flat Clone`: `368 / 1,444 µs` · `12,925 KiB/br`<br>`Bare HAMT (rpds)`: `2.4 / 4.6 µs` · `51.2 KiB/br` | **`PA 0.5 COW`**: **`0.7 / 0.8 µs`** · **`2.48 / 2.45 KiB/br`**<br>**`CasArena+Epoch`**: `9.1 / 13.7 µs` · **`1.12 KiB/br`** | **`20.6×–45.7×` less heap** than `Bare HAMT (rpds)` via sub-record sharing. *(On full-random replacement, matches `rpds` at `52–53 KiB/br`.)* |
| **Fixed-RAM `1.3 GiB` ABCI parallel forks (`2 GiB` RAM cap, 80% overlap)** | `buffa-flat`: `301` cap (`5,919 KiB/br`)<br>`Opaque IAVL+`: `2,152` cap (`816 KiB/br`)<br>`Opaque QMDB`: `4,336` cap (`376 KiB/br`) | **`qune-dd-parc3-v2-sealed`**: **`16,384+` live forks** at `1,808 MiB` RSS (**`36.1 KiB/br`** heap, `767 µs` p50) | **`54×`** `buffa-flat`, **`7.6×`** `IAVL+`, **`≥3.8×`** `QMDB` via sublinear CAS sharing. *(QMDB uses less total RAM below `~1,800` forks due to lower base RSS.)* |
| **Write-amp & CPU crossover (`64 KiB` record, 8 B edit, mac / Lin)** | `Opaque Merkle KV`: `66,793 B` · `36.9 / 44.8 µs` | **`PA 0.5`**: **`1,442 B`** · **`9.1 / 10.0 µs`** | **`46.3×` fewer bytes** and **`4.05×–4.49×` faster CPU** at `64 KiB`. *(Bytes cross over at `~512 B`, CPU crosses over at `~12 KiB`; below `4 KiB`, opaque KV is faster on CPU.)* |
| **Backend-grouped storage (`16,384 × 4 KiB`, mac / Lin)** | `Redb` / `SQLite` / `Fjall` Raw DB | **`PA 0.5 Provable (PA3B + OrderedReader)`**: `160 / 909 / 265 ns` pt rd; `10–22 µs` 1D range; `43–74 µs` 2D Morton; `1.0–1.6 ms` Linux sync wr (`75–98 µs` batch-20) | Near-raw-DB reads & `Batch20` with canonical Merkle proofs. *(`MmapProtectedSlab` cold reads are `5.4–12.8 µs` without a native B-tree.)* |
| **16,384-patient cohort SDC (`16` branches, mac / Lin)** | `Plain Buffa`: `68.8 / 78.5 ms`<br>`Flat 4-Plane Split`: `13.75 / 48.30 ms` (`656 MiB` heap) | **`Witnessable`**: **`0.52 / 0.67 ms`** (`6.0 MiB` heap)<br>**`CutBoundDerivedIndex`**: **`0.10 / 0.14 ms`** (`2.4 MiB` heap) | **`26×–73×`** (`Witnessable`) and **`137×–355×`** (`CutBoundDerivedIndex`) faster than manual `Flat 4-Plane Split`. |
| **Single-entry PQ zkVM (`K = 4,096`, `200.5 KiB` flat → `1.4 KiB` `Radix16V1`)** | Jolt Akita: `3,457 ms`<br>Jolt Whiteout (ZK): `3,704 ms`<br>Open Magnetar (`provable-120`): `45,230 ms` (`25.7 GiB` RSS) | **Jolt Akita**: **`374 ms`** (`9.24×`)<br>**Jolt Whiteout (ZK)**: **`524 ms`** (`7.07×`)<br>**Open Magnetar**: **`766 ms`** (**`59.1×`**, `1.00 GiB` RSS) | Precompile-free RV64I (`Open Magnetar`) amplifies structural gains from `7×` to **`59×` prove / `25.6×` RSS**. *(Magnetar v1 is non-hiding; use Whiteout for confidential witnesses.)* |
| **Federated cohort PQ zkVM (`K = 256` → Prio shares)** | Flat `2A`: `2,557 ms` (Whiteout) / `43,559 ms` (Magnetar)<br>`Flat 4-Plane`: `632 ms` (Whiteout) / `1,984 ms` (Magnetar) | **Whiteout**: `461 ms` inel / `552 ms` pos / `2,859 ms` excl<br>**Magnetar**: **`380 ms`** inel (`115×` / `5.2×`) / **`688 ms`** pos (`63×` / `2.9×`; `SHA-384`: `1,212 ms`) / **`18.6 s`** excl (`2.34×` vs flat) | Beats manual `Flat 4-Plane Split` on $O(1)$ and $O(\log_{16} K)$ strata on both provers; under uniform worst-case padding without a derived index, $\Omega(K)$ exclusion (`2B-excl`) is slower than `Flat 4-Plane Split`. |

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
