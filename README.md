<p align="center">
  <img src="docs/assets/protoarc-logo-pure-arc.jpg" alt="protoarc — Verifiable Structural Sharing for Versioned Protocol Buffers" width="280" />
</p>

<h1 align="center">protoarc</h1>

<p align="center">
  <strong>Verifiable structural sharing, selective cold hydration, and partial-visibility commitments for versioned Protocol Buffers in Rust.</strong>
</p>

<p align="center">
  <a href="paper/protoarc.pdf">Technical Paper (v0.3 PDF)</a> &middot;
  <a href="crates/protoarc-rule/SPEC.md">Format v3 Grammar &amp; Vectors</a> &middot;
  <a href="SPEC.md">Architecture Spec</a> &middot;
  <a href="bench/reproduction/README.md">Reproduce Paper Numbers</a> &middot;
  <a href="LIGERSTYLE.md">LigerStyle</a> &middot;
  <a href="LICENSE">MIT / Apache-2.0</a>
</p>

---

When a small part of a large Protocol Buffer message changes, conventional codecs (`prost`, `buffa`) copy, re-encode, and re-hash the entire struct—and any version-keyed cache or subscriber stream invalidates every downstream consumer, even when the fields visible to that consumer did not change.

**`protoarc`** (v0.3, commitment format v3) models any Protocol Buffer message as an immutable, reference-counted field tree (`ProtoArc`). Versions share unchanged subtrees in memory via `Arc<ProtoNode>` (`NodeRef::Hot`) and dehydrate subtrees to content-addressed blocks (`NodeRef::Cold`) **without changing any ancestor digest**.

## Core Capabilities

- **$O(\text{depth})$ Copy-on-Write Forking & Automatic Collection Promotion:** `ProtoArc::fork(&FieldDiff)` applies batched `FieldPath` edits in a single bottom-up pass while sharing untouched subtrees. Repeated lists above `COLLECTION_THRESHOLD` (`16`) promote automatically to 4-ary Merkle list trees; large `bytes`/`string` payloads split into balanced chunk trees; and under `PARC3` v2 (`MapScheme::Radix16V1`), `map<K, V>` fields above `16` entries promote automatically to a compact `u16`-bitmap 16-way persistent radix `MerkleMap` (and canonically demote on deletion) while decoupling SHA-256 nibble routing from active commitment hashes (`SHA-256`, `BLAKE3`).
- **`Hot` $\leftrightarrow$ `Cold` Digest Invariance & Selective Hydration:** Child sub-messages, chunk trees, and promoted collections enter parent node bodies (`PA3*` / `PH3*`) solely through bare 32-byte digests. `ProtoArc::from_cold` and `select_hydrating` fetch and verify only the blocks along authorized `FieldPath` prefixes, leaving unselected siblings cold on disk or in remote block stores.
- **Two Explicit Selective-Disclosure Modes:**
  - `RedactionMode::None` (`PA3M`): physically omits withheld subtrees and computes a projected `Selection` root whose `TreeHash` remains invariant across hidden mutations—eliminating $O(K)$ cache and pub/sub invalidation storms.
  - `RedactionMode::PlainHash` (`PH3M`): replaces withheld fields, list items, map values, or unhydrated chunks in place with typed `(stub_tag, kind_tag, value_digest)` stubs normalizing to the **exact unredacted canonical `TreeHash`** while concealing inline sibling scalars in `FieldProof` witnesses.
- **Deferred Speculative Hashing:** Speculative candidate branches share structure immediately and defer cryptographic hashing until a winning candidate is committed, persisted, or proven (`14.6×` faster across 64 speculative branches when committing 1 winner).
- **Schema Flexibility (`buffa`, `.proto` descriptors, or pure-Rust `#[derive(Schema)]`):** Interoperates at the wire level with `prost` and `buffa` (`CanonicalScheme`, `ExactScheme`, `CosmosAdr027Scheme`, `DeclaredScheme`), supports one-pass streaming wire hashing (`root_from_wire`), and offers `#[derive(Schema)]` (`protoarc-schema`) to declare Edition 2023 protobuf schemas and typed paths directly on Rust types without `.proto` files.

---

## When to Use `protoarc` — and When Not To

Empirical medians from the [ProtoArc v0.3 Technical Paper](paper/protoarc.pdf) (Apple M4 Max, `rustc --release`, 741 trials, 41,110 semantic-oracle assertions, zero-byte canonical wire parity):

| Workload | `prost` / Conventional Baseline | `buffa` Borrowed View | `protoarc` (v0.3) | Recommendation |
|---|---:|---:|---:|---|
| **One-shot 180 B decode & discard** | `0.60 µs` | **`0.16 µs`** | `2.48 µs` | Use **`buffa`** or **`prost`** for stateless single-read wire parsing. |
| **64 retained versions (256 KB FHIR, nested edit)** | `20.80 µs`/ver · `17.07 MiB` | `22.95 µs`/ver · `17.16 MiB` | **`0.97 µs`/ver · `146.7 KiB`** | **`protoarc`** (`21×` faster forks, **`119×` less retained heap**; `Root-COW` still clones `17 MiB`). |
| **Dense batch rewrite ($\ge 50\%$ sections edited)** | **`13.84 µs`** | — | `16.38 µs` (lazy) | Latency crosses over near ~50% mutation density (`protoarc` still saves `2.8×+` heap). |
| **64 speculative branches (1 winner committed)** | `1,013 µs` (clone) | — | **`31.92 µs`** (`466.6 µs` if all 64 hashed) | **`protoarc`** deferred hashing (`14.6×` over eager hashing). |
| **1% selective cold read (256 KB, 100 sections)** | `49.50 µs` · `129×` read amp | `12.77 µs` (in-RAM view) | **`5.02 µs` · `1.07×` read amp** | **`protoarc`** fetches `2.1 KB` for `1.97 KB` output (`119×` less storage I/O). |
| **256 streaming state subscribers (TCP loopback)** | `10.79 ms` · `1.31 MB` wire | — | **`96.96 µs` · `5.12 KB` wire** (`159.8 µs` w/ proofs) | **`protoarc`** selective push (`111×` faster, `256×` less wire traffic). |
| **1M-op Twitter Cluster 52 L1+L2 cache replay** | `32.89%` hit · `991.7 MiB` origin | — | **`35.55%` hit · `788.9 MiB` origin** | Visibility `TreeHash` + shared `PA3*` subtree blocks cut origin bandwidth by **`20.5%`**. |
| **Structured 64.1 KiB records in QMDB (`16` forks)** | `812 µs` (`variable::Db` blobs) | — | **`168 µs`** (fixed QMDB over `ProtoArc` digests) | Composing `ProtoArc` beneath authenticated KV keeps latency flat as record size grows `7×`. |

---

## Quick Start

### 1. Forking, Cold Dehydration, Selective Hydration, and Merkle Proofs

```rust
use std::collections::BTreeMap;
use protoarc::{
    EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue, MemStore, NodeRef,
    ProtoArc, ProtoNode, RedactionMode, Scalar, verify_proof,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Build a 2-child structured message tree (field 1 = order id, field 2 = shipping, field 3 = billing).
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

    // O(depth) copy-on-write fork: mutates shipping.zip (path [2, 2]) while sharing `billing` by Arc.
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

    // Dehydrate v2 into a content-addressed BlockStore, then hydrate ONLY path [2, 2] from cold storage.
    let store = MemStore::new();
    let committed_root = v2.dehydrate(&store)?;
    let cold = ProtoArc::from_cold(committed_root, &store, RedactionMode::None)?;
    let partial = cold.hydrate_path(&zip_path, &store)?;

    // Hot <-> Cold digest invariance: `billing` (field 3) is still Cold, yet root TreeHash is identical!
    assert_eq!(partial.tree_hash(), committed_root);
    Ok(())
}
```

### 2. Rust-Native Schemas with `#[derive(Schema)]` (`protoarc-schema`)

Declare Edition 2023 Protocol Buffer schemas, deterministic wire codecs, and typed `FieldPath` accessors directly on Rust structs and enums—no `.proto` files or `protoc` invocation needed:

```rust
use protoarc::RedactionMode;
use protoarc_schema::{Described, Schema, lower, pool_of, raise};

#[derive(Schema, Debug, Clone, PartialEq)]
#[schema(name = "example.ledger.v1.Position")]
struct Position {
    #[schema(tag = 1)]
    account_id: String,
    #[schema(tag = 2)]
    notional_ticks: i64,
}

let pool = pool_of::<Position>()?;
let pos = Position { account_id: "acct-7".into(), notional_ticks: 250_000 };
let arc = lower(&pool, &pos, RedactionMode::None)?;
assert_eq!(raise::<Position>(&pool, &arc)?, pos);
assert_eq!(Position::paths().notional_ticks().to_field_path(), protoarc::FieldPath::fields(&[2]));
```

---

## Selective Disclosure (`select`, `drop`, and `apply`)

`ProtoArc::select(paths)`, `drop(paths)`, and `apply(&Mask { select, drop })` project an arc to an arc in the same `RedactionMode`, compose cleanly, and accept wildcards (`[*]`) and index ranges. `apply` executes in one pass: `select` retains reachable paths (an empty `select` retains the whole message), and `drop` removes paths inside that selection. List indices refer to original positions; under `NONE`, chain operations on the returned `Selection`, which tracks shortened list lengths and positional placeholders. Because `ProtoNode` is schema-free, projection verbs accept a `FieldKindTable` (`protoarc_wire::field_kinds` builds one from a `buffa` descriptor). Any selected `Cold` subtree is hydrated on demand via `*_hydrating` against a `BlockStore`.

| Mode | Withheld value becomes | Resulting root | Lists | Empty selection (`Selection::nothing_set()`) |
|---|---|---|---|---|
| `NONE` (`PA3M`) | Physically omitted | Projected `Selection` root (invariant across hidden edits) | Original indices with default placeholders before last kept item | Empty message |
| `PLAIN_HASH` (`PH3M`) | Typed digest stub (`0x11 \|\| kind \|\| value_digest`); wholly hidden list chunks use `PH3H` | **Unchanged canonical root** | Original length preserved; stubs at hidden indices | Every field replaced by a stub |

> **Security & Unknown-Field Notes:** Under `PLAIN_HASH`, preserved unknown wire fields remain verbatim in the trailing unknown-field section rather than converting to stubs, so masks that would hide a kept node's unknown fields are refused. Materializing a `PLAIN_HASH` tree back to standard protobuf wire bytes (`protoarc-wire`) omits stubs and re-indexes lists from `0`. Where withheld fields have low-entropy scalar domains, verify projections via authority-signed `NONE` projection statements or high-entropy/salted preimages to prevent offline dictionary guessing against raw value digests.

---

## Workspace Architecture

`protoarc` enforces strict bottom-up crate layering (`cargo test --test layering_invariants`) and `#![forbid(unsafe_code)]` across all pure-Rust crates (confining `unsafe` strictly to optional `mmap` slabs and the C11 FFI boundary):

| Crate | Role |
|---|---|
| **`protoarc`** (root) | Lightweight facade re-exporting `protoarc-rule`, `protoarc-tree`, and `protoarc-wire` (no `prost`, `cel-core`, or bench deps). |
| **`crates/protoarc-rule`** | `#![no_std]` (`alloc` optional; `sha2` + `blake3` only). `NodeView<D>`, format v3 `PA3*`/`PH3*` codecs, `PARC3` v1/v2 `ProtoArcProfile` & `TreeDesc`, exact-bit floats, `ChunkTreeConfig`, `#![no_std]` proof/absence/update-witness verifiers, and normative [`SPEC.md`](crates/protoarc-rule/SPEC.md) + test vectors. |
| **`crates/protoarc-tree`** | Zero-`buffa` immutable COW `ProtoNode` / `ProtoArc`, `BlockStore` / `MemStore` / `ShardedBlockStore` / `CachedBlockStore`, `StoreBackedTree`, 4-ary `MerkleCollection`, compact `u16`-bitmap 16-way `MerkleMap`, `PARC3` v2 `MapScheme::Radix16V1` promotion/demotion, `WatchSet`, `ProtoArcObserver`, and optional `mmap` `SlabBuilder` / `SlabPin`. |
| **`crates/protoarc-wire`** | `buffa 0.9.2` wire interop: `CompiledSchema`, descriptor-guided `from_wire` / `to_wire_compiled`, single-pass streaming `root_from_wire`, pluggable `EncodingScheme`s (`CanonicalScheme`, `ExactScheme`, `CosmosAdr027Scheme`, `DeclaredScheme`), `BuffaTree`, `CanonicalFieldPath`, and `google.protobuf.Any`. |
| **`crates/protoarc-schema`** & **`protoarc-derive`** | `#[derive(Schema)]` proc-macro emitting Edition 2023 protobuf descriptors, deterministic wire codecs, and compile-time `Path<T, V>` selectors directly from Rust structs and enums. |
| **`crates/protoarc-codec`** | Streaming wire-to-JSON and projected JSON codecs (see [`docs/CODECS.md`](docs/CODECS.md)). |
| **`crates/protoarc-build`** | Build-time `FileDescriptorSet` code generator emitting zero-allocation `NodeView<TreeHash>` and `ProtoArcCompiled` implementations alongside `buffa-build` structs. |
| **`crates/protoarc-cel`** | `cel-core` integration over `ProtoArcMessageValue` with a 16-shard root-transposition `CelEvalCache` and `tree_hash` / `changed_paths` CEL host extensions. |
| **`crates/protoarc-c`** | C11 FFI (`rlib`, `staticlib`, `cdylib`) for zero-copy reads, `FieldDiff` drafts, and local forks, continuously verified by `crates/protoarc-c/abi-test`. |
| **`crates/protoarc-prost`** | Isolated `prost` / `prost-reflect` adapter (`ProstTree`), kept out of the default `protoarc` dependency graph. |
| **`crates/protoarc-sim`** | Deterministic simulation canaries and randomized differential state-machine checks. |
| **`crates/protoarc-bench`** | Multi-shape (`Wide`, `Deep`, `Blob`), multi-size (`S..XXXXL`), multi-backend Criterion benchmark sweeps. |

---

## Reproducing the Paper & Running Benchmarks

### 1. Standalone v0.3 Paper Micro-Reproduction (`0` external harness dependencies)

Reproduces the five core micro-benchmarks from [`paper/protoarc.pdf`](paper/protoarc.pdf) (180 B control vs. 64-version 256 KB FHIR crossover with live heap tracking, 64-branch deferred speculative hashing, 1%–100% cold selective hydration with 0-byte wire verification, compact `u16`-bitmap `MerkleMap`, and `PARC3` v1 $\to$ v2 profile evolution) in seconds:

```bash
cd bench/reproduction
cargo run --release
```

### 2. Workspace Criterion Sweeps (`protoarc-bench`)

```bash
# Shape (wide, deep, blob) x size (S..XXXXL) x backend sweep
cargo bench -p protoarc-bench --bench backends

# Filter to specific shapes or payload sizes
cargo bench -p protoarc-bench --bench backends -- --shapes wide,deep --sizes L,XXXXL

# Hash algorithms, redaction modes, ChunkTreeConfig, verify/cache modes, and wire schemes
cargo bench -p protoarc-bench --bench configs

# CEL predicate evaluation with CelEvalCache + tree_hash/changed_paths
cargo bench -p protoarc-bench --bench cel
```

---

## Documentation & Specifications

- **[`paper/protoarc.pdf`](paper/protoarc.pdf)** ([source](paper/protoarc.md), [figure notebook](paper/reproduce_figures.ipynb)) — *ProtoArc: Verifiable Structural Sharing for Versioned Protocol Buffers* (v0.3 Technical Paper).
- **[`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md)** — Normative byte-level `protoarc:v3` block/commitment grammar (`PA3*`, `PH3*`, `PARC3` v1/v2, `PATD` v2/v3) and deterministic test vectors.
- **[`SPEC.md`](SPEC.md)** — Workspace architecture, encoding schemes, and roadmap items.
- **[`docs/CODECS.md`](docs/CODECS.md)** — Wire and JSON projection codecs.
- **[`LIGERSTYLE.md`](LIGERSTYLE.md)** — Engineering taste and safety leanings (adapted from TigerStyle).

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([`LICENSE`](LICENSE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
