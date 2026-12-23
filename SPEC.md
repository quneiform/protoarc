# `protoarc` v0.4.0 Architecture & Format Specification

Status: **v0.4.0** (commitment format v3 `PARC3`, profile v2 `MapScheme::Radix16V1`, MSRV `1.88`).

---

## 1. Crate Architecture

`protoarc` is organized as a focused, bottom-up layered Cargo workspace with a lightweight root facade (`protoarc`) re-exporting `protoarc-rule`, `protoarc-tree`, and `protoarc-wire`:

1. **`protoarc-rule`** (`crates/protoarc-rule`, `#![no_std]`, `alloc` default feature, `sha2` + `blake3` only):
   - Normative byte-level specification ([`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md)) and deterministic test vectors.
   - Read-only `NodeView<D>` visitor interface and unified `BodyEncoder` driving `hash_node`, `hash_node_dyn`, and `encode_node_block`.
   - Compact unified node bodies (`PA3M` / `PA3B` under `RedactionMode::None`, `PH3M` / `PH3B` / `PH3H` under `RedactionMode::PlainHash`), minimal LEB128 varints, 1-byte kind tags, exact-bit floats, domain-separated hashing, chunk trees, 4-ary list collections (`COLLECTION_THRESHOLD = 16`), multi-algorithm roots (`HashAlgorithm::Sha256 = 1`, `HashAlgorithm::Blake3 = 2`), and `#![no_std]` (+ `alloc`) proof and update-witness verifiers.
   - `ProtoArcProfile` (`PARC3`) and `TreeDesc` (`PATD`) descriptors supporting profile v1 (inline maps) and profile v2 (`MapScheme::Radix16V1`, tag `0x12`).
2. **`protoarc-tree`** (`crates/protoarc-tree`, zero `buffa` dependency):
   - Immutable structurally shared `ProtoNode` / `ProtoArc`, single-rebuild batched copy-on-write `fork`, `select` / `drop` / `apply(Mask)`, on-demand per-algorithm hash caching, and `Hot` (`Arc<ProtoNode>`) / `Cold` (`ColdRef`, `ColdCollection`) residency invariance.
   - Transactional `FieldDeltaV1` (`PFD1`) binary delta codec with bounded validation (duplicate-field and duplicate-key rejection, depth `<= 64`, item count `<= 65,536`, payload `<= 64 MiB`).
   - Fallible `BlockStore` implementations (`MemStore`, `ShardedBlockStore`, `CachedBlockStore`, optional `MmapProtectedSlab`) and borrowed `Dehydrator<'store, S>` persistence sessions keeping immutable nodes oblivious to store residency.
   - Compact `u16`-bitmap 16-way persistent radix `MerkleMap` (`PARC3` v2 `MapScheme::Radix16V1`), 4-ary `MerkleCollection`, proof/absence/witness generators, and optional `mmap` `SlabBuilder` / `SlabPin` / `FrozenLeaf`.
   - `migrate_v2_to_v3` historical format migration reader (isolated in private `migrate::v2`).
3. **`protoarc-wire`** (`crates/protoarc-wire`, `buffa 0.9.2` + `buffa-descriptor`):
   - Descriptor-guided `from_wire`, `from_wire_with_scheme`, `to_wire_with_scheme`, `from_wire_raw`, `to_wire_raw`, `ProtoArcWireExt`, and `FrozenLeafExt::as_buffa_view` (under `mmap`).
   - One-pass raw-wire rooting (`root_from_wire`, `roots_from_wire`, `root_from_wire_with_scheme`) implementing `NodeView` over borrowed `&[u8]` slices without constructing a `ProtoNode` tree.
   - Pluggable `EncodingScheme`s (`ExactScheme`, `CanonicalScheme`, `CosmosAdr027Scheme`, `ImplementationScheme`, `DeclaredScheme`) and `BuffaTree`.
   - `descriptor_path`: typed Edition-2023 `CanonicalFieldPath` resolution over `protoarc.FieldPath` (`proto/protoarc/path.proto`, wire-compatible with `buf.validate.FieldPath` fields 1–10 plus wildcard `11` and `IndexRange` `12`), overlap classification, edition-aware presence checks, `SchemaDigestIndex`, and `google.protobuf.Any` helpers.
4. **`protoarc-codegen`** (`crates/protoarc-codegen` + `conformance/`):
   - Descriptor-driven compiler emitting specialized Rust code alongside `buffa` types across three materialization profiles:
     - **Flat (`PFD1`)**: typed edits, `apply_recording`, `diff`, `apply_delta`, and delta projection.
     - **Persistent (COW)**: immutable structurally shared wrappers over unchanged sub-messages and promoted maps without cryptographic hashing.
     - **Merkle (`PARC3 v2`)**: eager/lazy `Radix16V1` commitment wrappers, borrowed `Dehydrator` persistence, and inclusion/disclosure witness helpers.
5. **`protoarc-sim`** (`crates/protoarc-sim`):
   - Deterministic simulation canaries (`sim-canaries` feature) and differential state-machine checks.

---

## 2. Core Data Model & Format Rules

- **`TreeHash`**: `(AlgorithmId, [u8; 32])` with `HashAlgorithm::Sha256 = 1` and `HashAlgorithm::Blake3 = 2` (`#[non_exhaustive]`).
- **`FieldDeltaV1` (`PFD1`)**: `"PFD1" || 0x01 || varint(n_ops) || (varint(field_no) || op_tag || payload)*` with `op_tag` values `1=SetBytes`, `2=Clear`, `3=Nested`, `4=MapPatch`, `5=RepeatedPatch`, and `6=Unknown`.
- **`PARC3` v3 Commitments**: Domain tags feed literally into the hasher and never enter stored blocks:
  - `RedactionMode::None`: `"protoarc:v3:message" || body` stored as `"PA3M" || body` (bucket: `"protoarc:v3:bucket"` / `"PA3B"`).
  - `RedactionMode::PlainHash`: each field commits via `"protoarc:v3:ph:value"` into `"PH3M" || digest_body` so withheld entries become typed stubs (`0x11 || kind || value_digest`) without changing the root; wholly hidden chunks store `"PH3H" || chunk_digest`.
  - Promoted lists (`> 16` elements) commit as `0x10 || varint(len) || list_root`.
  - Promoted maps (`> 16` entries, `MapScheme::Radix16V1`) commit as `0x12 || varint(len) || root[32]` over `"protoarc:v3:collection"`, decoupling SHA-256 nibble routing from the active commitment hash.
- **Explicit presence**: Default scalars and empty values present in `ProtoNode::fields` are preserved and hashed distinctly from absent fields; `from_wire` and `root_from_wire` follow descriptor presence rules.

See [`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md) for the normative byte-level grammar and deterministic hex test vectors.

---

## 3. Formal Disclosure Specification

[`proofs/ProtoArcDisclosure.lean`](proofs/ProtoArcDisclosure.lean) (checked with Lean 4.37.1, `0 sorry`, `0 warnings`) formally verifies the algebraic disclosure specification and `Radix16V1` path-binding model:

- `med_mask_non_interference`: mutating restricted fields leaves the disclosed root invariant.
- `disclosure_homomorphism`: $P(S \oplus \Delta) = P(S) \oplus \Delta_P$.
- `radix16_path_binding` and `qualified_radix16_disclosure_qed`.

Formal refinement from the Lean 4 specification down to compiled Rust/RISC-V zkVM guest binaries remains future work.

---

## 4. Wire Encoding Schemes (`EncodingScheme`)

- **`ExactScheme` (`protoarc.encoding.Exact` `1.0.0`)**: Accepts any well-formed protobuf wire encoding (preserving message-level unknown fields; rejecting unknown fields inside map entries and invalid UTF-8).
- **`CanonicalScheme` (`protoarc.encoding.Canonical` `1.0.0`)**: Enforces the 8 canonical encoding rules in a single descriptor-guided pass (ascending fields, minimal varints, packed repeated scalars, descriptor-driven presence with `+0.0` as the only implicit float/double default, sorted maps, at most one `oneof` member, valid UTF-8 strings, opaque `bytes`/`Any.value`, and no unknown fields).
- **`CosmosAdr027Scheme` (`protoarc.encoding.CosmosAdr027` `1.0.0`)**: Enforces Cosmos ADR-027 rules, omits `-0.0` for implicit-presence floats/doubles, and rejects unknown and map fields.
- **`DeclaredScheme` & `ImplementationScheme`**: Unknown-preserving declared packing and version-range-pinned implementation compatibility (verified for `("cargo", "buffa", [0.9.0, 0.10.0), [])`).

---

## 5. Open / Deferred Items

1. Chunk size, chunk-tree arity, and inline-bytes threshold remain parameterized (`ChunkTreeConfig` has no `Default` in `protoarc-rule`).
2. `HashAlgorithm::Blake3 = 2` remains tracked on `quneiform/protoarc#3`.
3. Cross-language binary proof wire framing (`PFV1` is currently used for proof measurement serialization in `bench/protoarc-paper-bench`, while `protoarc-rule` exposes `FieldProof` as a `no_std` Rust struct).
4. `RedactionMode::SaltedHash` is reserved for a future revision.
