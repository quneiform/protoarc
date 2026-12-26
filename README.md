<p align="center">
  <img src="docs/assets/protoarc-logo-pure-arc.jpg" alt="ProtoArc — Verifiable Structural Sharing for Versioned Protocol Buffers" width="280" />
</p>

<p align="center">
  <strong>Verifiable, structurally shared, copy-on-write Protocol Buffers in Rust.</strong>
</p>

<p align="center">
  <a href="docs/README.md">Docs</a> &middot;
  <a href="docs/protoarc-08-guide.md">0.8 Guide</a> &middot;
  <a href="docs/arcstar-spec.md">ArcStar Spec</a> &middot;
  <a href="docs/protoarc-07-algebra-spec.md">Mask &amp; Disclosure Spec</a> &middot;
  <a href="crates/protoarc-view/README.md">Views</a> &middot;
  <a href="crates/protoarc-rule/SPEC.md">Wire &amp; Hash Grammar</a> &middot;
  <a href="CHANGELOG.md">Changelog</a> &middot;
  <a href="proofs/ProtoArcDisclosure.lean">Lean 4</a> &middot;
  <a href="proofs/tla/README.md">TLA+</a> &middot;
  <a href="LICENSE">MIT / Apache-2.0</a>
</p>

---

ProtoArc 0.8.0 is a Rust toolkit for versioned Protocol Buffers that need structural sharing, incremental updates, selective disclosure, or cryptographic proofs. It builds on [buffa](https://github.com/anthropics/buffa) with a no-std verification core (protoarc-rule), a copy-on-write field tree runtime (protoarc-tree), pluggable storage providers (Redb, SQLite, Fjall, mmapped protected slabs, and a cross-worker shared block pool), descriptor-driven code generation (protoarc-codegen), traced binary views (protoarc-view), and DER and C memory layout commitments (protoarc-arcstar, protoarc-der, and protoarc-layout).

Its design rests on a simple idea: the cost of maintaining, storing, selectively disclosing, and proving computations over structured data is governed by how explicitly the representation exposes unchanged substructure. Rather than forcing every workload into flat wire buffers or mandatory per-write Merkle trees, ProtoArc separates four independent choices — version everything, propagate what changes, share what makes sense and is permitted, and prove what matters.

---

## Highlights in 0.8.0

- **Cold sub-value byte ranges and no-std update witnesses.** Read, prove, and overwrite sub-slices inside large cold bytes or string leaves without hydrating untouched 4 KiB chunks. `FieldByteRangeUpdateWitness` verifies sub-chunk overwrites directly in no-std across SHA-256, BLAKE3, and Keccak-256, with chunk-boundary-safe UTF-8 checks and matching cold patch support in protoarc-view (`ColdInTree` and `put_patch_hydrating`).
- **Unified codegen structural sharing and Radix-16 projection parity.** Generated Merkle wrappers now share unchanged sub-message nodes, Radix-16 maps, byte buffers, and cached 4 KiB chunk digests across edits; support full nested, map, repeated, oneof, and unknown-field incremental patching; reconstruct zero-wire from any tree via `from_arc`; and pair with native Radix-16 map support across `select`, `drop`, `apply`, and selective key-path hydration.
- **First-class ArcStar crates for DER and C layouts.** The non-protobuf descriptor and commitment stack — protoarc-arcstar, protoarc-der, and protoarc-layout — is now promoted to top-level workspace crates (and optional root crate features `arcstar`, `der`, and `layout`) for schema-committed ASN.1 DER (such as X.509 certificates) and C struct or page-table selective disclosure.
- **Declarative cut-bound derived indexes.** Annotate map or repeated message fields in protobuf with option 50403 (`protoarc.derived_index`) to maintain cumulative counts, coalesced windowed interval sets, or concept rollups incrementally across cuts. The no-std verifier authenticates O(log_16 C) inclusion, O(log_16 C) matched absence without scanning raw collections, and chunked windowed washout proofs that open only 16 to 32 bracketing bytes.
- **Cross-worker shared block pool and whole-frontier branching.** Fork an in-memory provider in O(1) via `branch_head` while sharing newly computed subtrees across concurrent workers through a 64-shard content-addressed `SharedBlockPool`, keeping per-worker manifests, snapshots, and garbage collection isolated.
- **Hardening and formal verification.** Includes six P0 library hardening fixes and a 24-check TLC TLA+ verification suite covering six positive models (19.57 million distinct states) and 18 bug-injection negative controls, alongside region-hash singleflight memoization from 0.7.1.

See the [ProtoArc 0.8 Developer Guide](docs/protoarc-08-guide.md), the [ArcStar Specification](docs/arcstar-spec.md), and the [Changelog](CHANGELOG.md) for API walkthroughs and full details.

---

## Operational Profiles

Pick only the machinery your workload needs; every profile shares the same protobuf schema and canonical semantics.

| Profile | Mechanism | Best fit |
|---|---|---|
| Plain buffa | Flat protobuf encode/decode | One-shot stateless read-and-discard (use buffa directly) |
| Flat deltas (PFD1 / PFD2) | FieldDeltaV1 and overlap-free PatchTree deltas | Single-head incremental replication (59 B deltas on 389 KiB records) |
| Versioned COW | Immutable Arc-shared ProtoArc trees, zero hashing | High-density speculative branching and local history |
| Committed / CasArena | Lazy or winner PARC3 v2 (Radix-16 maps) with epoch arenas | Consensus forks, search rollouts, O(slabs) round teardown |
| Witnessable + Storage | Eager PARC3 v2, Redb/SQLite/Fjall/protected slabs, holds, ordered & Morton maps, byte-range proofs | Multi-audience selective disclosure, durable hosts, verifiable range/spatial queries |
| Provable (3 zkVMs) | no-std protoarc-rule (optional serde) on RISC Zero, Open Magnetar, and Lattice Jolt Whiteout | Verifiable integrity and confidential compliance |

---

## Benchmarks & Trade-Offs

Direct release measurements on dedicated sole-tenant GCP Ice Lake (`n2-node-128-864`, NUMA-0 pinned, single-source cohort manifest in [bench/paper_cohorts.toml](bench/paper_cohorts.toml), zero analytical extrapolations, output parity verified across all arms):

| Workload | Baseline | ProtoArc | Trade-off |
|---|---|---|---|
| 4,096 live branches (nested scalar edit, 50.4 KiB records) | Flat clone: 1,150 µs, 13,072 KiB/branch<br>Bare HAMT (rpds): 7.1 µs, 51.8 KiB/branch | ProtoArc COW: 0.85 µs, 2.22 KiB/branch<br>CasArena + Epoch: 18.3 µs, 1.11 KiB/branch | 23.3x to 46.7x higher fork density than bare HAMT via sub-record sharing. On full-random replacement, matches rpds at ~52 KiB/branch. |
| Unified ABCI forks (1.39 GB on-disk state, 2 GiB cap, 80% overlap) | Flat clone: 263 OOM (5,919 KiB/branch)<br>Opaque IAVL+: 2,067 OOM (816 KiB/branch)<br>Opaque QMDB: 4,498 OOM (376 KiB/branch) | Protected slab: 16,384 cap, 0 OOM (36.1 KiB/branch, 29,010 forks/GiB, 253 µs 4-block reorg) | 10.4x QMDB, 22.6x IAVL+, 163.7x flat clone fork density. QMDB uses less total RAM below ~1,800 forks due to lower base RSS. |
| Unified EVM forks (16k accounts, 64 concurrent forks) | revm CacheDB: 164.75 ms wall, 5,297 KiB/branch (198 forks/GiB) | Protected slab: 15.27 ms wall (10.8x faster), 21.0 KiB/branch (49,942 forks/GiB) | 251.9x higher fork density than revm CacheDB (871 µs reopen). |
| Write-amp and CPU crossover (64 KiB record, 8 B edit) | Opaque Merkle KV: 66,793 B written, 56.6 µs | ProtoArc: 1,442 B written, 14.2 µs | 46.3x fewer bytes and 3.99x faster CPU at 64 KiB. Bytes cross over around 512 B; CPU crosses over around 12 KiB (below 4 KiB, opaque KV is faster). |
| Single-key ZK (K = 4,096, cold-slab hydration, 21/21 tamper canaries) | RISC Zero: 65.70 s<br>Open Magnetar: 70.06 s (32.3 GiB)<br>Jolt Whiteout: 4.25 s | RISC Zero: 14.02 s (4.69x)<br>Open Magnetar: 1.41 s (49.6x, 695 MiB)<br>Jolt Whiteout: 1.08 s (3.91x) | Cold-slab hydration reads 8 blocks (43–55 µs). Crosses over at K = 64 (Magnetar), K = 256 (Whiteout), K = 1,024 (RISC Zero). |
| Private cohort ZK (K = 256, verifiable negative + derived index) | Unindexed negative: 149.05 s (RISC Zero), 34.81 s (Magnetar), 4.30 s (Whiteout) | Indexed negative query: 14.06 s (10.6x), 1.38 s (25.3x), 1.11 s (3.89x)<br>Derived index update: 24.85 s, 2.38 s, 1.24 s | Proves both per-write index construction and O(log_16 K) absence; breaks even at a single query on all three provers. |

---

## Quick Start

Add ProtoArc to your project:

```toml
[dependencies]
protoarc = "0.8"
# Optional features: "view", "arcstar", "der", "layout", "mmap", "mmap-protected-slab"
```

### 1. Forking, cold storage, selective hydration, and Merkle proofs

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
    root_fields.insert(
        2,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(RedactionMode::None, shipping, vec![]))),
    );
    root_fields.insert(
        3,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(RedactionMode::None, billing, vec![]))),
    );

    let v1 = ProtoArc::new(RedactionMode::None, root_fields, vec![]);

    // Copy-on-write fork: updates shipping.zip ([2, 2]) while sharing billing by Arc.
    let zip_path = FieldPath::fields(&[2, 2]);
    let diff = FieldDiff::new(vec![FieldEdit {
        path: zip_path.clone(),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Uint32(98101))),
    }]);
    let v2 = v1.fork(&diff)?;
    assert_ne!(v1.tree_hash(), v2.tree_hash());

    // Emit and verify a self-contained no-std Merkle inclusion proof.
    let proof = v2.prove(&zip_path)?;
    assert!(verify_proof(v2.tree_hash(), &proof, RedactionMode::None));

    // Dehydrate into content-addressed storage, then hydrate only path [2, 2].
    let store = MemStore::new();
    let committed_root = v2.dehydrate(&store)?;
    let cold = ProtoArc::from_cold(committed_root, &store, RedactionMode::None)?;
    let partial = cold.hydrate_path(&zip_path, &store)?;
    assert_eq!(partial.tree_hash(), committed_root);
    Ok(())
}
```

### 2. Region masks and algebraic mask trees

```rust
use protoarc_tree::{FieldPath, MaskTree, RegionMask, ZSet};

let patient = RegionMask::from_path(&FieldPath::fields(&[1]));
let address = RegionMask::from_path(&FieldPath::fields(&[1, 4]));

// Canonical Möbius difference: patient \ patient.address
let disclosable = patient.difference(&address);
assert!(disclosable.contains(&FieldPath::fields(&[1, 2])));
assert!(!disclosable.contains(&FieldPath::fields(&[1, 4])));

// Restrict an Abelian-group weighted demand tree to the disclosable region
let mut demand: MaskTree<ZSet<u64>> = MaskTree::new();
demand.insert(&FieldPath::fields(&[1]), ZSet::singleton(42, 1));
let restricted = demand.intersect(&disclosable);
assert_eq!(restricted.effective_at(&FieldPath::fields(&[1, 2])).weight(&42), 1);
assert_eq!(restricted.effective_at(&FieldPath::fields(&[1, 4])).weight(&42), 0);
```

### 3. Selective disclosure modes

Projecting a tree with `select`, `drop`, or `apply` traverses wildcards, index ranges, and Radix-16 maps in a single pass, with cold-hydrating variants for dehydrated storage:

| Redaction mode | Withheld value becomes | Resulting root | Lists |
|---|---|---|---|
| None (PA3M) | Physically omitted | Projected selection root (invariant to hidden edits) | Original indices with placeholders before last kept item |
| PlainHash (PH3M) | Typed digest stub | Unchanged canonical root | Original length preserved; stubs at hidden indices |
| SaltedHash (PHS3) | Per-leaf salted stub | Root-preserving and hiding against low-entropy guessing | Original length preserved; salted stubs |

---

## Workspace Layout

ProtoArc enforces strict bottom-up crate layering (`cargo test --test layering_invariants`) and forbids unsafe code across every pure-Rust crate, confining unsafe memory mapping strictly to optional mmap slabs.

| Crate / directory | Role |
|---|---|
| protoarc (root) | Facade crate re-exporting core modules and optional features (`view`, `arcstar`, `der`, `layout`, `mmap`, `mmap-protected-slab`). |
| crates/protoarc-rule | Zero-std verification core (optional alloc and serde; SHA-256, BLAKE3, Keccak-256), PARC3 v1/v2 block codecs, inclusion/absence/byte-range/update/cut-index verifiers, and [normative grammar](crates/protoarc-rule/SPEC.md). |
| crates/protoarc-tree | Zero-buffa copy-on-write field trees, PatchTree (PFD2), Radix-16 Merkle maps, StorageProvider traits, MemProvider and SharedBlockPool, ProtectedSlabProvider, CasArena, ordered and Morton maps, MaskTree algebra, singleflight region-hash caching, and CommittedDerivedIndex. |
| crates/protoarc-store-redb | Safe single-file ACID B-tree StorageProvider with native ordered indexes and bulk ingest. |
| crates/protoarc-store-sqlite | Safe bundled SQLite WAL StorageProvider with MVCC snapshots and ordered indexes. |
| crates/protoarc-store-fjall | Safe pure-Rust LSM-tree StorageProvider with MVCC snapshots and ordered indexes. |
| crates/protoarc-view | Safe provenance-traced views and lenses over opaque bytes (`InTree`, `ColdInTree`, `Pages`, `Derived`) for HTTP, form, Base64, RLP, SSZ, JSON, and Celestia — see [crates/protoarc-view/README.md](crates/protoarc-view/README.md). |
| crates/protoarc-wire | Buffa descriptor-guided protobuf wire decoding, encoding schemes, one-pass rooting, and extraction of custom options 50401, 50402, and 50403. |
| crates/protoarc-codegen | Descriptor-driven compiler emitting flat delta, persistent COW, and structurally shared Radix-16 Merkle wrappers over Buffa types. |
| crates/protoarc-arcstar | Protobuf options (50871 and 50872), lowering descriptors, schema/lowering roots, and bidirectional byte-range proof conversion. |
| crates/protoarc-der | Strict ASN.1 DER decoder and canonical encoder with traced byte regions for X.509 and PKIX selective disclosure. |
| crates/protoarc-layout | C structure and page-table memory layout decoder under target ABIs or explicit bit offsets. |
| crates/protoarc-sim | Deterministic simulation canaries and randomized differential state-machine checks. |
| proto/protoarc/ | Owned edition 2023 schemas: `path.proto` (50401), `mask_algebra.proto` (50402), `derived_index.proto` (50403), `arcstar.proto` (50871/50872), and `arcstar_lowering.proto`. |
| proofs/ | Lean 4 disclosure proof ([ProtoArcDisclosure.lean](proofs/ProtoArcDisclosure.lean)) and 6 TLC-verified TLA+ safety models ([proofs/tla/README.md](proofs/tla/README.md)). |
| bench/ | Continuous benchmark and conformance suite (protoarc-05-suite) and standalone paper benchmark suite (protoarc-paper-bench). |

---

## Running Tests, Benchmarks, and Proofs

```bash
# Workspace checks and tests (all features, MSRV 1.90)
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features

# Verify no-std rule crate
cargo check -p protoarc-rule --no-default-features
cargo check -p protoarc-rule --no-default-features --features alloc

# Unified benchmark and compatibility suite
cargo run --release --manifest-path bench/protoarc-05-suite/Cargo.toml -- \
  --config bench/protoarc-05-suite/configs/canon_medium.toml --track all

# Standalone paper benchmark suite
cargo run --release --manifest-path bench/protoarc-paper-bench/Cargo.toml -- \
  --cases bench/protoarc-paper-bench/cases/r6_review_cases.json

# Formal verification (Lean 4 and all 24 TLC TLA+ checks)
lean proofs/ProtoArcDisclosure.lean
python3 proofs/tla/check_all.py /path/to/tla2tools.jar
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE](LICENSE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
