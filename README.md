<p align="center">
  <img src="docs/assets/protoarc-logo-pure-arc.jpg" alt="protoarc — Verifiable Structural Sharing for Versioned Protocol Buffers" width="280" />
</p>

<p align="center">
  <strong>Descriptor-compiled, verifiable, structurally shared Protocol Buffers in Rust: PFD1 field deltas, COW trees, PARC3 v2 Radix-16 commitments, and selective disclosure.</strong>
</p>

<p align="center">
  <a href="crates/protoarc-rule/SPEC.md">PARC3 Grammar &amp; Vectors</a> &middot;
  <a href="SPEC.md">Architecture Spec</a> &middot;
  <a href="docs/protoarc-05-guide.md">0.5 Developer Guide</a> &middot;
  <a href="CHANGELOG.md">Changelog</a> &middot;
  <a href="proofs/ProtoArcDisclosure.lean">Lean 4 Proofs</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a> &middot;
  <a href="SECURITY.md">Security</a> &middot;
  <a href="LICENSE">MIT / Apache-2.0</a>
</p>

---

**`protoarc` v0.5.1** is a descriptor-driven Rust *information* compiler (`protoarc-codegen`) and structural-sharing runtime built alongside [`buffa`](https://github.com/anthropics/buffa) (`no_std`-clean core; zero `prost` or prover dependencies in core).

Its design follows a single thesis: **the cost of maintaining, selectively disclosing, and proving computations over structured data is governed by how explicitly the representation exposes unchanged substructure.** Rather than locking every workload into stateless flat buffers or mandatory per-write Merkle trees, `protoarc` decouples four orthogonal principles—*version everything; propagate what changes; share what makes sense and is permitted; prove what matters*:

- **Edit-Aware Field Deltas (`PFD1`):** Generated types implement `apply_recording(edit)` alongside snapshot `diff()`, emitting bounded, transactionally decoded `FieldDeltaV1` (`PFD1`) frames in $O(1)$ per known map-key update (`59 B` on `389 KiB` longitudinal records).
- **Persistent Structural Sharing (COW) Without Hashing:** Divergent historical cuts and speculative branches share unchanged subtrees in memory via `Hot` (`Arc<ProtoNode>`) pointers or dehydrated 32-byte `Cold(TreeHash)` digests without paying cryptographic hashing on unauthenticated hot paths.
- **`PARC3 v2` (`Radix16V1`) Commitments & Borrowed `Dehydrator<'store, S>` Sessions:** Maps promote automatically above 16 entries to a canonical 16-way persistent radix trie (`0x12 || varint(len) || root[32]`) with $O(\log_{16} K)$ dirty-path rehashing (`SHA-256`, `BLAKE3`), content-addressed `ChunkTreeConfig` blob deduplication, and session-scoped `Dehydrator` persistence that keeps immutable nodes oblivious to store residency.
- **Extensible Planar Cuts, Cut-Bound Derived Indexes & Epoch Salting:** Schemas declare policy-agnostic physical planes via `.proto` field annotations (`[(protoarc.sieve) = { use_classes: [...] }]`), failing closed on empty authorization and separating computational projections ($P_c$) from narrower disclosure projections ($P_d \subsetneq P_c$). `CutBoundDerivedIndex` tracks independent per-plane source cuts, `computation_digest` bindings, positive keys, searched intervals, and negative-result intervals (`"PCD1"` cold recovery with BLAKE3 integrity tags), while `EpochSaltKey` rotates external leaf commitments (`"PFS1"` proofs) across releases.
- **Homomorphic Incremental Disclosure & Formal Spec:** Generated recursive projection applies authorization masks to both states and `PFD1` deltas ($P(S \oplus \Delta) = P(S) \oplus \Delta_P$), pairing with `#![no_std]` Merkle inclusion proofs (`PFV1` wire framing in the benchmark suite) and optional RISC-V zkVM proving (evaluated across Lattice Jolt Akita, Lattice Jolt Whiteout at `~90-bit` est. PQ+ZK, and Open Magnetar `provable-120` standard-hash RV64I PQ). The algebraic disclosure specification and `Radix16V1` path-binding model are checked in Lean 4 ([`proofs/ProtoArcDisclosure.lean`](proofs/ProtoArcDisclosure.lean), `0 sorry`, `0 warnings`).

### Orthogonal Operational Profiles

| Profile | `PFD1` Deltas | COW Sharing | Commitment | Evidence / Proofs | Target Boundary |
|---|:---:|:---:|---|---|---|
| **Plain `buffa`** | — | — | Full-buffer SHA-256 | — | Stateless single-read wire parsing |
| **`Flat PFD1`** | ✓ | — | None | — | Single-head incremental replication |
| **`Versioned COW`** | ✓ | ✓ | None | — | High-density speculative branching & local history |
| **`Committed`** | ✓ | ✓ | Lazy / Winner `PARC3 v2` | — | Speculative consensus & periodic checkpoints |
| **`Witnessable`** | ✓ | ✓ | Eager `PARC3 v2` | Merkle inclusion / absence (`PFV1`) | Multi-audience selective disclosure & cold hydration |
| **`Provable / Blinded`** | ✓ | ✓ | Eager `PARC3 v2` | Jolt Akita (PQ) / Whiteout (PQ+ZK) | Untrusted / confidential policy compliance |

*(Note: `protoarc` distinguishes producer capabilities—`Committed`, `Witnessable`, `Provable`—from `Verified`, which is reserved strictly for an independent verifier's recorded acceptance of evidence.)*

## Core Capabilities

- **$O(\text{depth})$ Copy-on-Write Forking & Automatic Collection Promotion:** `ProtoArc::fork(&FieldDiff)` applies batched `FieldPath` edits in a single bottom-up pass while sharing untouched subtrees. Repeated lists above `COLLECTION_THRESHOLD` (`16`) promote automatically to 4-ary Merkle list trees; large `bytes`/`string` payloads split into balanced chunk trees; and under `PARC3` v2 (`MapScheme::Radix16V1`), `map<K, V>` fields above `16` entries promote automatically to a compact `u16`-bitmap 16-way persistent radix `MerkleMap` (and canonically demote on deletion) while decoupling SHA-256 nibble routing from active commitment hashes (`SHA-256`, `BLAKE3`).
- **`Hot` $\leftrightarrow$ `Cold` Digest Invariance & Selective Hydration:** Child sub-messages, chunk trees, and promoted collections enter parent node bodies (`PA3*` / `PH3*`) solely through bare 32-byte digests. `ProtoArc::from_cold` and `select_hydrating` fetch and verify only the blocks along authorized `FieldPath` prefixes, leaving unselected siblings cold on disk or in remote block stores.
- **Two Explicit Selective-Disclosure Modes:**
  - `RedactionMode::None` (`PA3M`): physically omits withheld subtrees and computes a projected `Selection` root whose `TreeHash` remains invariant across hidden mutations—eliminating $O(K)$ cache and pub/sub invalidation storms.
  - `RedactionMode::PlainHash` (`PH3M`): replaces withheld fields, list items, map values, or unhydrated chunks in place with typed `(stub_tag, kind_tag, value_digest)` stubs normalizing to the **exact unredacted canonical `TreeHash`** while concealing inline sibling scalars in `FieldProof` witnesses.
- **Deferred Speculative Hashing:** Speculative candidate branches share structure immediately and defer cryptographic hashing until a winning candidate is committed, persisted, or proven.
- **Pluggable Wire Schemes (`buffa` & `.proto` descriptors):** Interoperates at the wire level with `buffa` (`CanonicalScheme`, `ExactScheme`, `CosmosAdr027Scheme`, `DeclaredScheme`, `ImplementationScheme`) and supports one-pass streaming wire hashing (`root_from_wire`).

---

## Performance & Capacity At Scale

Measured on Apple M4 Max (`rustc --release`, IEC binary units; CPU conditions aggregated over `n=10` independent process replicates, single-entry prover runs over `n=3` quiet replicates; synthetic longitudinal OpenSAFELY-inspired clinical prescription schema and ABCI-inspired speculative state branching):

| Workload | Flat Baseline (`Plain Buffa` / `Flat PFD1`) | `protoarc` v0.4 | Takeaway |
|---|---|---|---|
| **Single-key update (`K = 4,096`, `380.3 KiB` record)** | `330.2 µs` · `389,445 B` (`Plain Buffa` encode + SHA-256) | **`3.33 µs` · `59 B`** (`Versioned COW`)<br>**`19.25 µs` · `1,794 B`** (`Witnessable`) | **`6,601×` smaller** incremental wire payload; **`17.2×` faster** authenticated updates. |
| **`101.4 MiB` synthetic branching (`P = 16`, size-preserving `50.4 KiB` [`51,597 B`] delta/br, zero hashing)** | `12.94 ms`/br · `108.2 MiB`/br (`Flat PFD1`) | **`19.97 µs`/br · `55.3 KiB`/br** (`Versioned COW`; `21.8 MiB` measured across `P = 4,096` scalar-edit branches) | **`648×` faster** branching and **`2,003×` lower per-branch heap** across measured forks (zero analytical extrapolations). |
| **`101.4 MiB` Merkle-committed branching (`P = 16`, `PARC3 v2`)** | `57.69 ms`/br · `108.2 MiB`/br (`Plain Buffa`) | **`97.83 µs`/br · `125.6 KiB`/br** (`Committed` winner/16)<br>**`160.2 µs`/br · `136.4 KiB`/br** (`Witnessable`; `21.9 MiB` across `P = 1,024` at `259 MiB`) | **`360×`–`590×` faster** than `Plain Buffa`, with direct measured residency up to `259 MiB × P = 1,024` and `10.0 GiB` Cold `MmapProtectedSlab`. |
| **Branch count scaling to `P = 4,096` (`K = 64`)** | `12.60 µs`/br · `135.10 MiB` inc. heap (`Plain Buffa`) | **`4.15 µs`/br · `10.64 MiB`** (`Versioned COW`)<br>**`44.50 µs`/br · `78.40 MiB`** (`Witnessable`) | **`12.7×` lower retained heap** (`Versioned COW`) at `4,096` concurrent branches. |
| **Retaining `C = 256` historical cuts (`K = 256`)** | `25.21 µs`/cut · `33.69 MiB` inc. heap (`Flat PFD1`) | **`0.87 µs`/cut · `0.16 MiB` inc. heap** (`Versioned COW`) | **`29.0×` faster** cut retention and **`210×` less incremental heap** at identical `59 B` deltas. |
| **32-audience selective disclosure (`K = 256`, 32 distinct masks)** | `67.69 µs` · `8,201 B`/audience (`Plain Buffa`) | **`6.83 µs` · `26 B`** (`Flat PFD1`)<br>**`34.55 µs` · `206 B`** (`Witnessable` incl. `180 B` `PFV1` proof) | **`315×` smaller** unauthenticated deltas; **`39.8×` smaller** verifiable disclosures. |
| **Simulated 3-tier TRE shard (`16,384` patients, equalized `192 B` L1)** | `8.45 µs` · `1,307 B/op` wr · `5.51 MiB` L3 rd (`Plain Buffa`)<br>`6.93 µs` · `1,563 B/op` wr · `2.80 MiB` L3 rd (`Flat PFD1`) | **`51.72 µs` · `127 B/op` wr · `1.15 MiB` L3 rd** (`Committed`)<br>**`56.43 µs` · `424 B/op` wr · `1.15 MiB` L3 rd** (`Witnessable`) | **`4.80×` lower L3 cold reads** (`2.44×` vs. projected flat) and **`10.29×` lower L3 write bytes/op** vs. `Plain Buffa`. |
| **Single-entry zkVM disclosure (`K = 4,096`, Lattice Jolt Whiteout PQ+ZK, `~90-bit` est. PQ)** | `3,704 ms` prove · `10.23M` cycles · `200.5 KiB` witness (flat wire scan) | **`523.7 ms` prove · `206,195` cycles · `1,438 B` witness** (`Radix16V1`; `607.9 ms` salted; `768.1 ms` full-record `K=16`) | **`49.6×` fewer cycles**, **`139.5×` smaller witness**, and **`7.07×` faster proving** (`4.27×` warm E2E). |
| **`10,000`-hypothesis speculative analysis (`16,384` records, Cut-bound derived index)** | `14.71 µs`/hyp · `782.7 MiB` live heap (`Plain Buffa` flat vector copy) | **`4.65 µs`/hyp · `161.4 MiB` live heap** (`Versioned COW` derived index; `16.5 KiB`/hyp) | **`4.85×` denser** and **`3.17×` faster** than flat index copies (`>4,000×` faster than full record rescans). |

*(Note: Full evaluation details appear in the companion `ProtoArc` working preprint, currently circulating privately for peer review prior to public archiving. When you only need one-shot stateless decode-and-discard with no history, branching, or redaction, use plain **`buffa`** directly.)*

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

    // Hot <-> Cold digest invariance: `billing` (field 3) is still Cold, yet root TreeHash is identical.
    assert_eq!(partial.tree_hash(), committed_root);
    Ok(())
}
```

### 2. Selective Disclosure (`select`, `drop`, and `apply`)

`ProtoArc::select(paths)`, `drop(paths)`, and `apply(&Mask { select, drop })` project an arc to an arc in the same `RedactionMode`, compose cleanly, and accept wildcards (`[*]`) and index ranges. `apply` executes in one pass: `select` retains reachable paths (an empty `select` retains the whole message), and `drop` removes paths inside that selection. List indices refer to original positions; under `NONE`, chain operations on the returned `Selection`, which tracks shortened list lengths and positional placeholders. Because `ProtoNode` is schema-free, projection verbs accept a `FieldKindTable` (`protoarc_wire::field_kinds` builds one from a `buffa` descriptor). Any selected `Cold` subtree is hydrated on demand via `*_hydrating` against a `BlockStore`.

| Mode | Withheld value becomes | Resulting root | Lists | Empty selection (`Selection::nothing_set()`) |
|---|---|---|---|---|
| `NONE` (`PA3M`) | Physically omitted | Projected `Selection` root (invariant across hidden edits) | Original indices with default placeholders before last kept item | Empty message |
| `PLAIN_HASH` (`PH3M`) | Typed digest stub (`0x11 \|\| kind \|\| value_digest`); wholly hidden list chunks use `PH3H` | **Unchanged canonical root** | Original length preserved; stubs at hidden indices | Every field replaced by a stub |

> **Security & Unknown-Field Notes:** Under `PLAIN_HASH`, preserved unknown wire fields remain verbatim in the trailing unknown-field section rather than converting to stubs, so masks that would hide a kept node's unknown fields are refused. Materializing a `PLAIN_HASH` tree back to standard protobuf wire bytes (`protoarc-wire`) omits stubs and re-indexes lists from `0`. Where withheld fields have low-entropy scalar domains, verify projections via authority-signed `NONE` projection statements or high-entropy/salted preimages to prevent offline dictionary guessing against raw value digests.

---

## Workspace Architecture

`protoarc` enforces strict bottom-up crate layering (`cargo test --test layering_invariants`) and `#![forbid(unsafe_code)]` across pure-Rust crates (confining `unsafe` strictly to optional `mmap` slabs):

| Crate / Path | Role |
|---|---|
| **`protoarc`** (root) | Lightweight facade re-exporting `protoarc-rule`, `protoarc-tree`, and `protoarc-wire`. |
| **`crates/protoarc-rule`** | `#![no_std]` (`alloc` optional; `sha2` + `blake3` only). `NodeView<D>`, format v3 `PA3*`/`PH3*` codecs, `PARC3` v1/v2 `ProtoArcProfile` & `TreeDesc`, exact-bit floats, `ChunkTreeConfig`, `#![no_std]` proof/absence/update-witness verifiers, and normative [`SPEC.md`](crates/protoarc-rule/SPEC.md) + test vectors. |
| **`crates/protoarc-tree`** | Zero-`buffa` immutable COW `ProtoNode` / `ProtoArc`, `FieldDeltaV1` (`PFD1`), `BlockStore` / `MemStore` / `ShardedBlockStore` / `CachedBlockStore`, borrowed `Dehydrator<'store, S>`, 4-ary `MerkleCollection`, compact `u16`-bitmap 16-way `MerkleMap`, `PARC3` v2 `MapScheme::Radix16V1`, `WatchSet`, `ProtoArcObserver`, and optional `mmap` `SlabBuilder` / `SlabPin`. |
| **`crates/protoarc-wire`** | `buffa 0.9.2` wire interop: `CompiledSchema`, descriptor-guided `from_wire` / `to_wire_compiled`, single-pass streaming `root_from_wire`, pluggable `EncodingScheme`s (`CanonicalScheme`, `ExactScheme`, `CosmosAdr027Scheme`, `DeclaredScheme`, `ImplementationScheme`), `BuffaTree`, `CanonicalFieldPath`, and `google.protobuf.Any`. |
| **`crates/protoarc-codegen`** | Descriptor-driven v0.4 compiler emitting typed edits, `PFD1` `apply_recording` / `apply_delta`, recursive state & delta projection, persistent COW wrappers, and `PARC3 v2` Merkle wrappers alongside `buffa` types (plus differential conformance suite in `conformance/`). |
| **`crates/protoarc-sim`** | Deterministic simulation canaries and randomized differential state-machine checks. |
| **`proofs/ProtoArcDisclosure.lean`** | Lean 4.37.1 machine-checked algebraic disclosure specification and `Radix16V1` path-binding model (`0 sorry`, `0 warnings`). |
| **`bench/protoarc-paper-bench`** | Standalone zero-external-harness benchmark suite covering all 15 paper CPU cases (including the equalized-L1 simulated 3-tier TRE shard) and orthogonal configuration checks. |

---

## Running Benchmarks & Proofs

### 1. Standalone v0.4 Paper Benchmark Suite (`bench/protoarc-paper-bench`)

```bash
# Fast 2-case smoke check
cargo run --release --manifest-path bench/protoarc-paper-bench/Cargo.toml

# Full 75 CPU conditions (15 cases x 5 profiles x n=10 isolated processes)
cargo run --release --manifest-path bench/protoarc-paper-bench/Cargo.toml -- \
  --cases bench/protoarc-paper-bench/cases/all_15_cases.json \
  --profile all --reps 10 --jsonl cpu_all75_p10.jsonl

# Simulated 3-tier TRE shard cache hierarchy (n=10 isolated processes)
cargo run --release --manifest-path bench/protoarc-paper-bench/Cargo.toml -- \
  --cases bench/protoarc-paper-bench/cases/cache_3tier_case.json \
  --profile all --reps 10 --jsonl tre_3tier_p10.jsonl

# Expanded r5 diversity, competitive KV baselines, 1..16 thread scaling, planar cuts & Prio SNIP suite
cargo run --release --manifest-path bench/protoarc-paper-bench/Cargo.toml -- \
  --cases bench/protoarc-paper-bench/cases/r5_new_cases.json \
  --reps 10 --jsonl r5_new_p10.jsonl
```

### 2. Compiled v0.4 Incremental & Power-Scale Examples (`protoarc-codegen-conformance`)

```bash
cargo run --release -p protoarc-codegen-conformance --example bench_e4_opensafely
cargo run --release -p protoarc-codegen-conformance --example bench_e5_power_scale
```

### 3. Lean 4 Formal Specification Check

```bash
lean proofs/ProtoArcDisclosure.lean
```

---

## Documentation & Specifications

- **[`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md)** — Normative byte-level `protoarc:v3` block/commitment grammar (`PA3*`, `PH3*`, `PARC3` v1/v2, `PATD` v2/v3) and deterministic test vectors.
- **[`SPEC.md`](SPEC.md)** — Workspace architecture, `PFD1`/`PARC3 v2` format summary, encoding schemes, and open items.
- **[`bench/protoarc-paper-bench/README.md`](bench/protoarc-paper-bench/README.md)** — Standalone paper benchmark suite guide.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([`LICENSE`](LICENSE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
