<p align="center">
  <img src="docs/assets/protoarc-logo-pure-arc.jpg" alt="ProtoArc — Verifiable Structural Sharing for Versioned Protocol Buffers" width="280" />
</p>

<p align="center">
  <strong>Verifiable, structurally shared, copy-on-write Protocol Buffers in Rust.</strong>
</p>

<p align="center">
  <a href="docs/protoarc-tour.html">Interactive Tour</a> &middot;
  <a href="CORE-ALGORITHMS.md">Core Algorithms</a> &middot;
  <a href="docs/README.md">Docs</a> &middot;
  <a href="docs/protoarc-09-guide.md">0.9 Guide</a> &middot;
  <a href="stdarc/README.md">StdArc</a> &middot;
  <a href="docs/protobuf-compatibility.md">Protobuf Compatibility</a> &middot;
  <a href="docs/arcstar-spec.md">ArcStar Spec</a> &middot;
  <a href="crates/protoarc-wasm/README.md">WASM Verifier</a> &middot;
  <a href="crates/protoarc-view/README.md">Views</a> &middot;
  <a href="crates/protoarc-rule/SPEC.md">Wire &amp; Hash Grammar</a> &middot;
  <a href="CHANGELOG.md">Changelog</a> &middot;
  <a href="proofs/ProtoArcDisclosure.lean">Lean 4</a> &middot;
  <a href="proofs/tla/README.md">TLA+</a> &middot;
  <a href="LICENSE">MIT / Apache-2.0</a>
</p>

---

ProtoArc 0.9.2 is a Rust toolkit for versioned Protocol Buffers that need structural sharing, incremental updates, selective disclosure, or cryptographic proofs. It builds on [buffa](https://github.com/anthropics/buffa) with a no-std verification core (protoarc-rule), a copy-on-write field tree, cold-spine ordered index, demand-driven cache, and multi-representation runtime (protoarc-tree), pluggable storage providers (Redb, SQLite, Fjall, mmapped protected slabs, configurable sharded block pools, and streaming HTTP CAS transport), a lightweight WebAssembly verifier (protoarc-wasm), descriptor-driven code generation (protoarc-codegen), strict ProtoJSON and Draft 2020-12 JSON Schema reflection (protoarc-wire), traced binary views (protoarc-view), and DER, C layout, and bundled protocol descriptors (protoarc-arcstar, protoarc-der, protoarc-layout, and protoarc-stdarc).

Its design rests on a simple idea: the cost of maintaining, storing, selectively disclosing, and proving computations over structured data is governed by how explicitly the representation exposes unchanged substructure. Rather than forcing every workload into flat wire buffers or mandatory per-write Merkle trees, ProtoArc separates four independent choices — version everything, propagate what changes, share what makes sense and is permitted, and prove what matters.

---

## Highlights in 0.9.2

- **Cold-spine ordered mutations, split-invariant folding, and demand-driven index catalogs.** `OrderedDelta::apply_cold_into_tx`, `commit_cold_into_tx`, and `plan_cold_patch_with_leaf_children` update only the modified PA3B spine directly from `prev_root` (mirroring deltas atomically into native Redb, SQLite, and Fjall ordered indexes) without holding a hot index in RAM. `OrderedBucketCache` accelerates repeated cold reads through a zero-copy streaming PA3B decoder, `fold_cold_roots` folds disjoint dynamic splits into bit-for-bit canonical unsplit roots with offline `prove_cold_range` and `prove_cold_morton_box` proofs, and `OrderedIndexCatalog` wires secondary index maintenance directly onto `FunctorDemand`.
- **Logarithmic demand-driven generic caching.** `DerivedCache` now supports multi-derivation `(region_hash, DerivationId)` memoization, a zero-hashing volatile fast path (`memoize_for_arc` with transparent promotion once hashed), split `BTreeMap` LRU eviction scaling at ~550–590 ns/op across 1M churn ops at 250k resident entries, separate guaranteed Cut-pinned retention vs. unpinned eviction budgets (`DerivedCachePolicy`, `CacheBudgetScope`, `DerivedCacheStats`, configurable `dead_sweep_probe`), and representation demand bridging (`RepId::ProtoWireExact`, `DerivationId::for_proto_wire*`, `FunctorDemand::register_rep`).
- **One-call fail-closed structural block and closure verification.** `verify_protoarc_block`, `verify_closure`, `verify_closure_with`, and `verify_closure_allowing_missing` validate all 15 v3/v3.1 block kinds across SHA-256, BLAKE3, and Keccak-256 in one operation — enforcing block magic, redaction mode consistency, structural body decoding, exact digests, typed child expectations (including `MapRoot`, `Bytes` vs. `String` chunks, `Message` vs. `Bucket`, and `PH3H` hidden chunk markers), and fail-closed rejection of v2 blocks, opaque blobs, and malformed bodies.
- **Zero-serde Cut transition witness kit for zkVMs and WebAssembly.** `CutTransitionWitness`, `CutTransitionJournal`, `ProofEnvelope::CutTransition`, `WitnessFieldEdit::MapCollection`, and `verify_cut_transition_wire_with_rule` prove sparse S0 to S1 state and derived-index transitions inside no-std guests with zero serde, postcard, or Buffa — exported in protoarc-wasm (`protoarc_verify_cut_transition`) and demonstrated end-to-end in [examples/zk-transition](examples/zk-transition/README.md).
- **Runtime indexing profiles, opt-in multi-hash, zero-clone proof walks, and scoped encrypted storage.** `IndexingProfile` provides non-hash-defining runtime presets (`stateless_verifier`, `beam_explorer`, `reactive_indexed`, `protected_slab`) while `DerivedCache` materializes its LRU and Cut-pin secondary indexes lazily. Default builds compile single-hash SHA-256 only (with BLAKE3 and Keccak-256 behind opt-in `blake3`, `keccak256`, and `multihash` Cargo features), proof verifiers in protoarc-rule walk zero-allocation borrowed merged views without cloning sibling maps or slices, and `EncryptedBlockStore` (`wrap_scoped_class_key`, `unwrap_scoped_class_key`) names scoped encrypted-at-rest disclosure domains accurately.
- **Linear batch mask and hydration-demand updates, core algorithms guide, and interactive WebAssembly tour.** `RegionMask::from_paths` and `HydrationDemand::{apply_path_deltas, apply_region_delta}` eliminate quadratic mask-union scaling across multi-branch rollout schedulers. [CORE-ALGORITHMS.md](CORE-ALGORITHMS.md) documents the end-to-end algorithms, and the [Interactive ProtoArc Tour](docs/protoarc-tour.html) runs real compiled Rust ProtoArc 0.9.2 in the browser via [examples/tour-wasm](examples/tour-wasm/README.md).
- **PaDB refactored onto 0.9.2 primitives.** [examples/padb](examples/padb/README.md) eliminates hand-rolled hot index mirrors and custom cold folding in favor of core `OrderedIndexCatalog`, `ColdOrderedPatch`, `OrderedBucketCache`, `fold_cold_roots`, and `prove_cold_morton_box` with dynamic on-demand algorithm registration across 2D Morton splits.

## Highlights in 0.9.1

- **Standard ArcStar descriptor library (stdarc and protoarc-stdarc).** Bundled proto3 and edition 2023 schemas for network headers (Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, TLS, UDP, and DNS with Wireshark-style dissection chains), POSIX and ELF64 C ABI structs, X.509 DER building blocks, and canonical JSON-in-Proto (`stdarc.json.Value`), re-exported behind the `stdarc` feature.
- **Strict ProtoJSON, standard well-known types, and schemaless JSON-in-Proto.** Zero-dependency RFC 8259 JSON parsing and encoding in protoarc-wire supports both schema-typed ProtoJSON (matching canonical binary wire tree hashes across camelCase/snake_case, 64-bit integer strings, enums, real oneofs, strict base64, maps, and standard well-known types including `Value`, `Struct`, `ListValue`, `Empty`, `Timestamp`, `Duration`, `FieldMask`, scalar wrappers, and `Any`) and schemaless canonical `stdarc.json.Value` trees with exact decimal canonicalization.
- **Mask-aware Draft 2020-12 JSON Schema and source comments.** Derive JSON Schemas directly from compiled Protobuf descriptors with `$defs`/`$ref` cycle handling, optional inline mode, edition 2023 required-field overrides, recursive `ProjectionMask` disclosure filtering, and extracted `.proto` comments across messages, fields, enums, services, and RPC methods.
- **Storage-backed bipartite MultiRep index.** Link one physical PARM-framed buffer to multiple canonical identities and keep multiple parameterized spellings per canonical node inside `RepArena` and `MultiRepArc`. Links persist incrementally via `OrderedProtoMap` and a nibble-radix GC pin tree (`RepArena::stage_into_tx`) alongside any Cut transaction and splice untouched JSON subtrees verbatim across copy-on-write edits.
- **Pure-ProtoArc MCP server example.** [examples/mcp-server](examples/mcp-server/README.md) demonstrates a zero-serde-json, zero-tokio stdio JSON-RPC 2.0 MCP server deriving disclosure-filtered tool schemas from `.proto` files, interning raw JSON arguments in `RepArena`, committing Cuts and representation indexes atomically, and serving speculative patch previews, WatchSet subscriptions, and offline proof verification.

## Highlights in 0.9.0

- **Zero-copy bytes::Bytes block buffers and unified configurable sharded pool.** `BlockStore` and `BlockReader` return `bytes::Bytes`, letting protected mmap slabs and Fjall hand back zero-copy slices via `Bytes::from_owner`. `SharedBlockPool` unifies directly onto `ShardedBlockStore<MemStore>` with configurable shard counts (default 64).
- **Canonical proof wire format and lightweight WebAssembly verifier.** [proto/protoarc/proof.proto](proto/protoarc/proof.proto) defines a deterministic Protobuf wire format for every proof and transition witness type, paired with a zero-dependency no-std codec in protoarc-rule and a standalone protoarc-wasm verifier (430.7 KiB raw, 113.6 KiB gzipped in 0.9.2 including sparse Cut transition verifiers).
- **Curated prelude, build-script helper, direct reflection, and Protobuf compatibility matrix.** Everyday imports live under `protoarc::prelude`; `protoarc_codegen::Build` collapses `protoc`, buffa-build, built-in `protoarc/*.proto` includes, and wrapper codegen into one builder call; `ProtoNodeReflectExt` converts hot trees directly to and from `DynamicMessage` without wire round-trips; and [docs/protobuf-compatibility.md](docs/protobuf-compatibility.md) documents and tests the full compatibility matrix and prost interop.
- **Streaming remote cold-block transport.** `RemoteBlockStore` and zero-dependency HTTP/1.1 `HttpCasTransport` front remote CAS gateways with a local sharded cache, fail-closed digest verification on every fetch, per-hash singleflight coalescing, batched `get_many`, and chunked-transfer streaming `prefetch_closure`.
- **ArcStar ergonomics and foreign-struct sharing examples.** Short `arc.*` annotations, native 32-bit/64-bit scalar defaults, `ignore_padding`, layout patching (`to_layout`, `patch_field`), layered packet dissection (`dissect_layers`), and four runnable examples under [examples/arcstar](examples/arcstar/README.md).

See the [ProtoArc 0.9 Developer Guide](docs/protoarc-09-guide.md), the [Protobuf Compatibility Guide](docs/protobuf-compatibility.md), the [ArcStar Specification](docs/arcstar-spec.md), the [WASM Verifier README](crates/protoarc-wasm/README.md), and the [Changelog](CHANGELOG.md) for full details.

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
protoarc = "0.9"
# Optional features: "view", "arcstar", "der", "layout", "stdarc", "mmap", "mmap-protected-slab", "blake3", "keccak256", "multihash"
```

### 1. Forking, cold storage, selective hydration, and Merkle proofs

```rust
use std::collections::BTreeMap;
use protoarc::prelude::*;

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
use protoarc::{FieldPath, MaskTree, RegionMask, ZSet};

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

Projecting a tree with `select`, `drop`, or `apply` traverses wildcards, index ranges, and Radix-16 maps in a single pass, with cold-hydrating variants for dehydrated storage. The core PARC3 commitment layer defines two node redaction modes (`RedactionMode::None` and `RedactionMode::PlainHash`; a native salted node mode is reserved):

| Redaction mode | Withheld value becomes | Resulting root | Lists |
|---|---|---|---|
| None (PA3M) | Physically omitted | Projected selection root (invariant to hidden edits) | Original indices with placeholders before last kept item |
| PlainHash (PH3M) | Typed digest stub | Unchanged canonical root | Original length preserved; stubs at hidden indices |

For low-entropy fields (such as booleans, dates, or medical codes) that must resist offline dictionary probing against a committed root, ProtoArc provides plane-and-epoch PRF salting as a separate disclosure layer in protoarc-tree (`UseClassSieve`, `EpochSaltKey`, and `SaltedRecordTree` with PFS1 proofs). Each field or map entry is committed under a deterministic per-plane, per-epoch salt derived from `EpochSaltKey`, keeping hidden values indistinguishable while allowing independent plane key rotation or crypto-shredding.

---

## Workspace Layout

ProtoArc enforces repository-contained workspace manifests (`cargo test --test layering_invariants`) and forbids unsafe code across pure-Rust library crates, confining unsafe code strictly to optional mmap slabs and the `wasm32` C-ABI boundary in protoarc-wasm.

| Crate / directory | Role |
|---|---|
| protoarc (root) | Facade crate re-exporting core modules and optional features (`view`, `arcstar`, `der`, `layout`, `stdarc`, `mmap`, `mmap-protected-slab`, `blake3`, `keccak256`, `multihash`). |
| crates/protoarc-rule | Zero-std verification core (optional alloc and serde; SHA-256, BLAKE3, Keccak-256), PARC3 v1/v2 block codecs, `proof.proto` wire codec, inclusion/absence/byte-range/update/Cut-transition verifiers, and [normative grammar](crates/protoarc-rule/SPEC.md). |
| crates/protoarc-tree | Zero-buffa copy-on-write field trees, PatchTree (PFD2), Radix-16 Merkle maps, StorageProvider traits, HAMT-manifest MemProvider and configurable SharedBlockPool, ProtectedSlabProvider, CasArena, fail-closed `verify_protoarc_block` / `verify_closure*`, cold-spine PA3B ordered and Morton maps (`OrderedIndexCatalog`, `OrderedBucketCache`, `fold_cold_roots`), MaskTree algebra, logarithmic demand-driven `DerivedCache`, `CommittedDerivedIndex` + Cut transition builders, `UseClassSieve` / `SaltedRecordTree`, and storage-backed bipartite MultiRep (`RepArena`, `MultiRepArc`). |
| crates/protoarc-store-redb | Safe single-file ACID B-tree StorageProvider with native ordered indexes and bulk ingest. |
| crates/protoarc-store-sqlite | Safe bundled SQLite WAL StorageProvider with MVCC snapshots and ordered indexes. |
| crates/protoarc-store-fjall | Safe pure-Rust LSM-tree StorageProvider with MVCC snapshots and ordered indexes. |
| crates/protoarc-view | Safe provenance-traced views and lenses over opaque bytes (`InTree`, `ColdInTree`, `Pages`, `Derived`) for HTTP, form, Base64, RLP, SSZ, JSON, and Celestia — see [crates/protoarc-view/README.md](crates/protoarc-view/README.md). |
| crates/protoarc-wire | Buffa descriptor-guided binary protobuf, strict ProtoJSON and WKTs, canonical JSON-in-Proto, Draft 2020-12 JSON Schema generation, direct `DynamicMessage` reflection, one-pass rooting, and extraction of custom options 50401, 50402, and 50403. |
| crates/protoarc-codegen | Descriptor-driven compiler emitting flat delta, persistent COW, and structurally shared Radix-16 Merkle wrappers over Buffa types, plus `protoarc_codegen::Build`. |
| crates/protoarc-arcstar | Protobuf options (50871–50874 and short `arc.*` 50880–50891, 50894–50896), lowering descriptors, schema/lowering roots, and bidirectional byte-range proof conversion. |
| crates/protoarc-der | Strict ASN.1 DER decoder and canonical encoder with traced byte regions for X.509 and PKIX selective disclosure. |
| crates/protoarc-layout | C structure and page-table memory layout decoder, encoder, patcher, and layered packet dissector under target ABIs or explicit bit offsets. |
| crates/protoarc-stdarc | Compiled descriptors and helpers for the bundled standard ArcStar library in [stdarc/](stdarc/README.md) (network headers, POSIX/ELF64 C FFI structs, X.509 DER, and canonical JSON-in-Proto). |
| crates/protoarc-wasm | Standalone WebAssembly and wire verifier for canonical `proof.proto` proofs depending strictly on protoarc-rule — see [crates/protoarc-wasm/README.md](crates/protoarc-wasm/README.md). |
| crates/protoarc-sim | Deterministic simulation canaries and randomized differential state-machine checks. |
| examples/arcstar | Runnable foreign-struct structural-sharing examples (cross-ABI C structs, X.509 DER fleets, paged guest RAM, and layered HTTP/TCP/IPv4/Ethernet dissection) — see [examples/arcstar/README.md](examples/arcstar/README.md). |
| examples/mcp-server | Pure-ProtoArc stdio JSON-RPC 2.0 MCP server demonstrating descriptor-derived JSON Schema, storage-backed MultiRep, atomic Cuts, WatchSet subscriptions, disclosure planes, and proof verification — see [examples/mcp-server/README.md](examples/mcp-server/README.md). |
| examples/padb | Runnable Spanner-inspired example database demonstrating hard locality over disclosure planes (use-class sieves, scoped AEAD storage, epoch-salted boundaries) and soft locality over 2D Morton Z-order splits on core 0.9.2 `OrderedIndexCatalog`, `ColdOrderedPatch`, `OrderedBucketCache`, and `fold_cold_roots` — see [examples/padb/README.md](examples/padb/README.md) and [examples/padb/SPEC.md](examples/padb/SPEC.md). |
| examples/tour-wasm | Real Rust ProtoArc 0.9.2 WebAssembly runtime compiled to `wasm32-unknown-unknown` powering all live steps in the [Interactive ProtoArc Tour](docs/protoarc-tour.html) — see [examples/tour-wasm/README.md](examples/tour-wasm/README.md). |
| examples/zk-transition | Minimal no-std zkVM Cut transition guest verifier depending strictly on protoarc-rule (zero serde, zero postcard, zero Buffa) proving S0 to S1 state and derived-index transitions with adapter snippets for Jolt Whiteout, Open Magnetar, and RISC Zero — see [examples/zk-transition/README.md](examples/zk-transition/README.md). |
| proto/protoarc/ | Owned edition 2023 (`path.proto`, `proof.proto`, `mask_algebra.proto`, `derived_index.proto`) and proto3 (`arc.proto`, `arcstar.proto`, `arcstar_dissect.proto`, `arcstar_lowering.proto`) schemas. |
| proofs/ | Lean 4 disclosure proof ([ProtoArcDisclosure.lean](proofs/ProtoArcDisclosure.lean)) and 6 TLC-verified TLA+ safety models ([proofs/tla/README.md](proofs/tla/README.md)). |
| bench/ | Continuous benchmark and conformance suite (protoarc-05-suite) and standalone paper benchmark suite (protoarc-paper-bench). |

---

## Running Tests, Benchmarks, and Proofs

```bash
# Workspace checks and tests (all features, MSRV 1.90)
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features

# Verify no-std rule crate and WebAssembly verifier
cargo check -p protoarc-rule --no-default-features
cargo check -p protoarc-rule --no-default-features --features alloc
cargo build -p protoarc-wasm --target wasm32-unknown-unknown --profile wasm-release

# Runnable examples (PaDB, zero-serde ZK Cut transitions, MCP server, ArcStar, storage/0.7 benches)
cargo run -p protoarc-padb-example --example geo_ledger_demo
cargo run -p protoarc-zk-transition-example --example zk_transition_demo
cargo test -p protoarc-mcp-server-example
cargo run --release --features conformance,mmap-protected-slab --example bench_storage_providers
cargo run --release --example protoarc_07_bench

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
