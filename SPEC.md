# ProtoArc 0.9.2 Architecture and Format Specification

Status: 0.9.2 (commitment format v3 PARC3 v1/v2, canonical proof and Cut-transition wire format `proof.proto`, MSRV 1.90).

---

## 1. Crate Architecture

ProtoArc is organized as a layered, workspace-contained Cargo workspace (`cargo test --test layering_invariants`) with a lightweight root facade (`protoarc`) re-exporting core modules and optional features (`view`, `arcstar`, `der`, `layout`, `stdarc`, `mmap`, `mmap-protected-slab`). Pure-Rust library crates enforce `#![forbid(unsafe_code)]`, confining unsafe code strictly to optional mmap slabs and the `wasm32` C-ABI boundary in protoarc-wasm.

1. **protoarc-rule** (`crates/protoarc-rule`, `#![no_std]`, optional `alloc` and `serde`; SHA-256, BLAKE3, Keccak-256):
   - Normative byte-level specification ([crates/protoarc-rule/SPEC.md](crates/protoarc-rule/SPEC.md)) and deterministic test vectors.
   - Read-only `NodeView<D>` visitor interface and unified `BodyEncoder` driving `hash_node`, `hash_node_dyn`, and `encode_node_block`.
   - Compact unified node bodies (PA3M / PA3B under `RedactionMode::None`, PH3M / PH3B / PH3H under `RedactionMode::PlainHash`), minimal LEB128 varints, 1-byte kind tags, exact-bit floats, domain-separated hashing, chunk trees, 4-ary list collections (`COLLECTION_THRESHOLD = 16`), promoted Radix-16 map roots (`0x12` / PA3X), multi-algorithm roots (`Sha256 = 1`, `Blake3 = 2`, `Keccak256 = 3`), and no-std (+ alloc) inclusion, absence, byte-range, sparse Radix-16 update-witness (`WitnessFieldEdit::MapCollection`, `verify_and_update_radix16_v1*`, `verify_and_update_batch_tree`), cut-bound derived-index, and zero-serde `CutTransitionWitness` verifiers.
   - `ProtoArcProfile` (PARC3 v1/v2) and `TreeDesc` (PATD v2/v3) descriptors, plus the zero-dependency canonical `proof.proto` wire codec (`proof_codec`) covering proofs, sparse update witnesses, `CutTransitionWitness`, and `CutTransitionJournal`.
2. **protoarc-tree** (`crates/protoarc-tree`, zero Buffa dependency):
   - Immutable structurally shared `ProtoNode` and `ProtoArc`, copy-on-write `fork`, `select` / `drop` / `apply`, on-demand per-algorithm hash caching, and hot/cold residency invariance.
   - Transactional `FieldDeltaV1` (PFD1) and overlap-free `PatchTree` (PFD2, whole-field and sub-value byte overwrites/splices) binary delta codecs, including cold sub-chunk reads, patches, and update witnesses.
   - Unified `StorageProvider` architecture with `bytes::Bytes` zero-copy block buffers, `SnapshotView` volatile holds, `PublishedManifest` (PAM1) durable holds, closed-index `reclaim_unreachable`, persistent HAMT-manifest `MemProvider`, configurable `ShardedBlockStore` / `SharedBlockPool`, optional `ProtectedSlabProvider` (`MmapProtectedSlab` with WAL and zero-heap mmapped `PASG` v2 index), `CasArena` + `EpochScope`, `RemoteBlockStore` + `HttpCasTransport`, bounded-memory cross-provider `transfer`, and fail-closed structural block & DAG closure verification (`ExpectedBlockKind`, `VerifiedBlock`, `verify_protoarc_block`, `verify_closure`, `verify_closure_with`, `verify_closure_allowing_missing`).
   - Compact 16-way persistent radix `MerkleMap` (`MapScheme::Radix16V1`), 1D `OrderedProtoMap`, cold-spine PA3B ordered mutations (`OrderedDelta::{apply_cold_into_tx, commit_cold_into_tx, plan_cold_patch*}`), verification-isolated `OrderedBucketCache`, split-invariant `fold_cold_roots` and cold range/Morton proofs, demand-driven `OrderedIndexCatalog`, 2D–4D Morton spatial maps, `CommittedDerivedIndex` + `CutBoundDerivedIndex` + `CutTransitionWitness` builders, and plane-and-epoch PRF salting (`UseClassSieve`, `EpochSaltKey`, `SaltedRecordTree` / PFS1).
   - Open four-class `MaskTree<A>` and Möbius-inversion `RegionMask` algebra (`CommittedMaskTree`, `HydrationDemand`, `HashDemand`, `FunctorDemand` with representation demand registration, logarithmic multi-derivation `DerivedCache` with `DerivedCachePolicy`, `CacheBudgetScope`, configurable `dead_sweep_probe`, and zero-hashing volatile `memoize_for_arc`, `ExposureTracker`, and vectorized masked maps).
   - Storage-backed incremental bipartite MultiRep index (`RepArena`, `MultiRepArc`, `RepNodeBuilder`, `CrepId` / `MrepId` / `RepId` including `RepId::ProtoWireExact`, `PARM` blocks, `OrderedProtoMap` link persistence, `MrepPinTree`, and `RepArena::stage_into_tx`).
3. **protoarc-store-redb**, **protoarc-store-sqlite**, and **protoarc-store-fjall**:
   - Pure-safe `StorageProvider` implementations over ACID B-tree (Redb), bundled WAL SQLite, and pure-Rust LSM (Fjall, zero-copy `Bytes::from_owner`) with MVCC snapshots and native `OrderedReader` / `OrderedWriter`.
4. **protoarc-view** (`crates/protoarc-view`, feature `view`):
   - Provenance-traced views and lenses over opaque bytes (`InTree`, `ColdInTree`, `Pages`, `Derived`) for HTTP, form, Base64, RLP, SSZ, JSON, and Celestia/TxRaw, proving sub-value fields directly against the enclosing ProtoArc root via `FieldByteRangeProof`.
5. **protoarc-wire** (`crates/protoarc-wire`, Buffa + `buffa-descriptor`):
   - Descriptor-guided binary wire (`from_wire`, `to_wire`, `ExactScheme`, `CanonicalScheme`, `CosmosAdr027Scheme`, `DeclaredScheme`, `ImplementationScheme`), one-pass raw-wire rooting (`root_from_wire`), direct zero-wire `DynamicMessage` reflection (`ProtoNodeReflectExt`), and extraction of custom options 50401 (`protoarc.sieve`), 50402 (`protoarc.algebra`), and 50403 (`protoarc.derived_index`).
   - Strict RFC 8259 typed ProtoJSON (`from_json`, `to_json`, `JsonScheme`, standard WKTs), schemaless canonical JSON-in-Proto (`stdarc.json.Value`), MultiRep JSON splicing (`from_json_multirep`, `to_json_multirep`), and mask-aware Draft 2020-12 JSON Schema generation with `SourceComments`.
6. **protoarc-codegen** (`crates/protoarc-codegen`):
   - Descriptor-driven compiler emitting flat delta (PFD1), persistent COW, and structurally shared Radix-16 Merkle wrappers alongside Buffa types, plus the optional `protoarc_codegen::Build` build-script helper.
7. **protoarc-arcstar**, **protoarc-der**, **protoarc-layout**, and **protoarc-stdarc**:
   - Schema-driven non-protobuf binary commitments and lowerings (options 50871–50874 and short `arc.*` 50880–50891, 50894–50896; Wireshark-style dissection metadata), strict ASN.1 DER (`DerScheme`), C ABI and explicit-offset layout decoding/patching/dissection (`LayoutScheme`), and the bundled standard descriptor library under `stdarc/`.
8. **protoarc-wasm** (`crates/protoarc-wasm`):
   - Standalone WebAssembly and safe Rust wire verifier for canonical `proof.proto` proofs and Cut transition witnesses depending strictly on protoarc-rule (430.7 KiB raw, 113.6 KiB gzipped; 13 C-ABI exports).
9. **protoarc-sim** (`crates/protoarc-sim`):
   - Deterministic simulation canaries and randomized differential state-machine checks.

---

## 2. Core Data Model and Format Rules

- **TreeHash:** `(AlgorithmId, [u8; 32])` with `HashAlgorithm::Sha256 = 1`, `HashAlgorithm::Blake3 = 2`, and `HashAlgorithm::Keccak256 = 3` (`#[non_exhaustive]`).
- **FieldDeltaV1 (PFD1), FieldDiff (PAFD v1), and PatchTree (PFD2 / PAFD v2):**
  - PFD1 (`FieldDeltaV1`): `"PFD1" || 0x01 || varint(n_ops) || (varint(field_no) || op_tag || payload)*` with `op_tag` values 1 (SetBytes), 2 (Clear), 3 (Nested), 4 (MapPatch), 5 (RepeatedPatch), and 6 (Unknown).
  - PAFD v1 (`FieldDiff`): `"PAFD" || 0x01 || ...` binary encoding for structural `FieldDiff` edits.
  - PFD2 (`PatchTree`): `"PAFD" || 0x02 || ...` canonical overlap-free patch tree supporting both whole-field edits and sub-value `BytePatchOp::Overwrite` / `BytePatchOp::Splice` operations with exact composition and inversion.
- **PARC3 v3 Commitments:** Domain tags feed literally into the hasher and never enter stored blocks:
  - `RedactionMode::None`: `"protoarc:v3:message" || body` stored as `"PA3M" || body` (bucket: `"protoarc:v3:bucket"` / `"PA3B"`).
  - `RedactionMode::PlainHash`: each field commits via `"protoarc:v3:ph:value"` into `"PH3M" || digest_body` so withheld entries become typed stubs (`0x11 || kind || value_digest`) without changing the root; wholly hidden chunks store `"PH3H" || chunk_digest`.
  - Promoted lists (`> 16` elements) commit as `0x10 || varint(len) || list_root`.
  - Promoted maps (`> threshold` entries, `MapScheme::Radix16V1`) commit as `0x12 || varint(len) || map_root[32]` (`PA3X` block) over `"protoarc:v3:map:radix16:v1"`, decoupling SHA-256 nibble routing from the active commitment hash.
- **PARM MultiRep Blocks:** Realized physical buffers stored in `RepArena` use a 4-byte `"PARM"` framing prefix hashed by SHA-256, verified fail-closed on cold read and snapshot reload, and linked to canonical `CrepId`s inside an `OrderedProtoMap` (PA3B) with GC pins in a persistent nibble-radix tree (`MrepPinTree`).
- **Canonical Proof Wire Format (`proto/protoarc/proof.proto`):** Deterministic edition 2023 Protobuf wire encoding for `FieldProof`, `ByteRangeProof`, `FieldByteRangeProof`, `CollectionProof`, `KeyedMapInclusionProof`, `KeyedMapAbsenceProof`, `KeyedMapUpdateWitness`, `MapFieldAbsenceProof`, `WitnessNode`, `CutCommitment` (`protoarc.cut.v1`), `CutWindowedWashoutProof`, `CutTransitionWitness`, `CutTransitionJournal`, and versioned `ProofEnvelope`, implemented directly in no-std `protoarc_rule::proof_codec`.
- **Selective Disclosure Salting:** Core node format defines `RedactionMode::None` and `RedactionMode::PlainHash` (`SaltedHash` reserved). Plane-and-epoch PRF salting against offline dictionary probing is provided in protoarc-tree via `UseClassSieve`, `EpochSaltKey`, and `SaltedRecordTree` (PFS1 proofs).
- **Explicit Presence:** Default scalars and empty values present in `ProtoNode::fields` are preserved and hashed distinctly from absent fields; wire and JSON decoders follow descriptor presence rules.

See [crates/protoarc-rule/SPEC.md](crates/protoarc-rule/SPEC.md) for the normative byte-level grammar and deterministic hex test vectors, [docs/protoarc-07-algebra-spec.md](docs/protoarc-07-algebra-spec.md) for the mask and disclosure algebra, and [docs/arcstar-spec.md](docs/arcstar-spec.md) for ArcStar schema and lowering rules.

---

## 3. Formal Verification

- **Lean 4 Disclosure Proofs ([proofs/ProtoArcDisclosure.lean](proofs/ProtoArcDisclosure.lean)):** Checked with Lean 4 (0 sorry, 0 warnings), verifying `med_mask_non_interference` (mutating restricted fields leaves the disclosed root invariant), `disclosure_homomorphism` ($P(S \oplus \Delta) = P(S) \oplus \Delta_P$), `radix16_path_binding`, and `qualified_radix16_disclosure_qed`.
- **TLA+ Safety Models ([proofs/tla/README.md](proofs/tla/README.md)):** Six TLC-verified models (storage lifecycle, `CasArena`, WAL/PASG protected slabs, ordered indexes, memory branching, and region singleflight) paired with 18 bug-injection negative controls (24 TLC checks total).

Formal refinement from the Lean 4 specification down to compiled Rust/RISC-V zkVM guest binaries remains future work.

---

## 4. Encoding Schemes

- **ExactScheme (`protoarc.encoding.Exact` 1.0.0):** Accepts any well-formed protobuf wire encoding (preserving message-level unknown fields; rejecting unknown fields inside map entries and invalid UTF-8).
- **CanonicalScheme (`protoarc.encoding.Canonical` 1.0.0):** Enforces canonical protobuf wire rules in a single descriptor-guided pass (ascending fields, minimal varints, packed repeated scalars, descriptor-driven presence with `+0.0` as the only implicit float/double default, sorted maps, at most one oneof member, valid UTF-8 strings, opaque bytes/`Any.value`, and no unknown fields).
- **CosmosAdr027Scheme (`protoarc.encoding.CosmosAdr027` 1.0.0):** Enforces Cosmos ADR-027 rules, omits `-0.0` for implicit-presence floats/doubles, and rejects unknown and map fields.
- **DeclaredScheme and ImplementationScheme:** Unknown-preserving declared packing and version-range-pinned implementation compatibility.
- **JsonScheme (`protoarc.encoding.ProtoJson` 1.0.0, protoarc-wire::json):** Strict RFC 8259 ProtoJSON matching `CanonicalScheme` tree hashes, standard well-known types, and schemaless canonical JSON-in-Proto (`stdarc.json.Value`).
- **DerScheme (`protoarc.encoding.Der` 0.1.0, protoarc-der):** Canonical ASN.1 DER decoding and encoding under ArcStar lowerings (`EncodingScheme` implementation).
- **LayoutScheme (protoarc-layout):** Checked ABI and explicit-offset C memory and network packet layout lowering scheme for `from_layout`, `to_layout`, `patch_layout`, `patch_field`, and `dissect_layers`.

---

## 5. Open / Deferred Items

1. Chunk size, chunk-tree arity, and inline-bytes threshold remain caller-supplied (`ChunkTreeConfig` has no `Default` in protoarc-rule; workspace defaults use 256 B inline, 4,096 B chunks, arity 4).
2. `RedactionMode::SaltedHash` remains reserved in the core PARC3 node format; plane-and-epoch PRF salting is currently realized as an outer layer via `UseClassSieve`, `EpochSaltKey`, and `SaltedRecordTree`.
3. Remaining additive hard/soft storage-locality hooks (1–4 in [examples/padb/SPEC.md](examples/padb/SPEC.md)) are targeted for ProtoArc 1.0; prefix-root folding, cold-spine ordered mutations, and `OrderedIndexCatalog` (hook 5) shipped in ProtoArc 0.9.2.
