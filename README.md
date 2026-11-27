# protoarc

> **Status: v2** — 4-crate layered workspace (`protoarc-rule` `#![no_std]` + `sha2` only, `protoarc-tree` `buffa`-free COW/store/map, `protoarc-wire` `buffa` interop + one-pass rooting + descriptor-guided paths, `protoarc-cel` CEL bridge) with compact unified `PAB3`/`PABB` layout, exact-bit floats, parameterized chunk-tree bytes, multi-algorithm roots, and pluggable `EncodingScheme`s.

## Workspace Layout

- **`crates/protoarc-rule`** (`#![no_std]`, `default = ["alloc"]`, `sha2` only): Read-only `NodeView<D>` interface, unified `BodyEncoder`, compact `body` / `PAB3` / `PABB` codec, exact-bit floats, parameterized `ChunkTreeConfig`, multi-algorithm `RuleHasher` / `HasherAlg`, `#![no_std]` proof/absence/update-witness verification, and normative [`SPEC.md`](crates/protoarc-rule/SPEC.md) + test vectors.
- **`crates/protoarc-tree`** (depends on `protoarc-rule`, `bytes`, `thiserror`, optional `memmap2`; **zero `buffa`**): Immutable COW `ProtoNode` / `ProtoArc`, per-algorithm on-demand hash cache (`OnceLock` SHA-256 fast path + `RwLock` extra algorithms), multi-algorithm `NodeRef::Cold(ColdRef)`, `BlockStore` / `MemStore` with direct-body verification on untrusted load and chunk-tree `PABR`/`PABN`/`PABL` blocks, 4-ary `MerkleCollection`, encapsulated `MerkleMap`, proof/witness generators, and optional `mmap` `SlabBuilder` / `SlabPin` / `FrozenLeaf`.
- **`crates/protoarc-wire`** (depends on `protoarc-rule`, `protoarc-tree`, `buffa`, `buffa-descriptor`, `buffa-reflect`): Descriptor-guided `from_wire` / `to_wire_with_scheme` / `ProtoArcWireExt`, one-pass raw-bytes + descriptor v2 rooting (`root_from_wire`, `roots_from_wire`, `root_from_wire_with_scheme`) without building `ProtoNode`, `EncodingScheme` (`ExactScheme`, `CanonicalScheme`, `CosmosAdr027Scheme`, `ImplementationScheme`), and `FrozenLeafExt::as_buffa_view` (under `mmap`).
- **`crates/protoarc-wire`** also holds `descriptor_path` (descriptor-guided `CanonicalFieldPath` resolution, distinct from the structural `protoarc_tree::path`, overlap classification, edition-aware presence, reads, writes, removals, projection, `SchemaDigestIndex`) and `any` (`google.protobuf.Any` packing for `DynamicMessage` and generated messages).
- **`crates/protoarc-cel`** (depends on `protoarc-wire`, `buffa-reflect`, `buffa-types`, `cel-core`; generates `cel.expr`): `BuffaProtoRegistry` for `cel-core` over a `buffa_reflect::DescriptorPool`, conversions between `buffa_reflect::Value`, `cel_core::Value` and `cel.expr.Value`, `CheckedExpr` and `Ast` in both directions, and checked-expression evaluation.
- **Root `protoarc` crate**: Facade re-exporting `protoarc-rule`, `protoarc-tree`, and `protoarc-wire` (not `protoarc-cel`, so the facade does not pull in `cel-core`).

## Prune versus disclosure

`protoarc-tree` has two ways to cut a tree down to a `FieldMask`, and they are for different jobs.

- **`ProtoArc::project` / `project_with` is a structural prune** for internal use. Hidden child messages stay behind as `Cold` hashes and unknown fields are kept, so the root hash matches the original when every hidden field is a message; hidden scalars, bytes, strings, lists and maps are dropped, which changes it. It is not a commitment, and it is not a way to show data to someone who may not see the rest: an unsalted hash of low-entropy content can be guessed. It does not return the whole collection for a subscripted mask (`lines[2]`, `m["k"]`): both return `ArcError::SubscriptInPrune`.
- **`ProtoArc::disclose` / `disclose_hydrating` is the disclosure projection.** It builds a new tree holding only the selected values: hidden fields are absent with no hash or `Cold` reference, unknown fields survive only under the whole-message (empty path) mask, `lines[i]` keeps original indices with default placeholders before `i`, `m["k"]` keeps one entry, and a selected value that is still `Cold` (or that the store cannot supply) is an error, and the result is `None` when nothing selected is set. The tree carries no schema, so the caller passes a `FieldKindTable` saying which fields are singular, lists, maps or oneof members; every disclosed value is checked against it, including values inside a message selected whole.

## Documentation

- [`SPEC.md`](SPEC.md) — Workspace overview, data model, encoding schemes, and open items.
- [`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md) — Normative `protoarc:v2` rule specification and deterministic test vectors.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
