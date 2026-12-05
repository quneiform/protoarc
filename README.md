# protoarc

> **Status: v3** — Layered Rust workspace (`protoarc-rule` `#![no_std]` + `sha2` only, `protoarc-tree` `buffa`-free COW/store/cache/observer, `protoarc-wire` `buffa` interop + compiled/descriptor routing + one-pass rooting, `protoarc-build` codegen, `protoarc-cel` CEL bridge, plus `protoarc-c`, `protoarc-prost`, `protoarc-bench`) with format v3 (`PA3*`/`PH3*`), `NONE` and `PLAIN_HASH` redaction modes, exact-bit floats, parameterized chunk-tree bytes, 4-ary Merkle list collections, multi-algorithm roots, and pluggable `EncodingScheme`s.

## Running the Synthetic Benchmarks

```bash
# Parameter sweep across shapes (wide, deep, blob) x sizes (S..XXXXL) x backends
cargo bench -p protoarc-bench --bench backends --offline

# Filter by shape or size
cargo bench -p protoarc-bench --bench backends --offline -- --shapes wide,deep --sizes L,XXXXL

# Backend config sweep (hash algorithms x modes, ChunkTreeConfig, verify/cache modes, wire schemes)
cargo bench -p protoarc-bench --bench configs --offline

# CEL evaluation over ProtoArcMessageValue + CelEvalCache + tree_hash/changed_paths
cargo bench -p protoarc-bench --bench cel --offline
```

*(Domain-specific benchmarks live in `qune bench`.)*

## Workspace Layout

- **`crates/protoarc-rule`** (`#![no_std]`, `default = ["alloc"]`, `sha2` only): Read-only `NodeView<D>` interface, unified `BodyEncoder`, format v3 block codecs (`PA3*`/`PH3*`), exact-bit floats, parameterized `ChunkTreeConfig`, multi-algorithm `RuleHasher` / `HasherAlg`, `#![no_std]` proof/absence/update-witness verification, and normative [`SPEC.md`](crates/protoarc-rule/SPEC.md) + test vectors.
- **`crates/protoarc-tree`** (depends on `protoarc-rule`, `bytes`, `thiserror`, optional `memmap2`; **zero `buffa`**): Immutable COW `ProtoNode` / `ProtoArc`, `StoreBackedTree` remote/cold tree backend, `ProtoArcObserver` / `ObservedTree`, 16-shard bounded-byte `CachedBlockStore` + mode-scoped `NodeCache`, `TypedNodeRef<T>` / `CachedNode<T>`, per-algorithm on-demand hash cache, `BlockStore` / `MemStore` / `ShardedBlockStore`, 4-ary `MerkleCollection`, encapsulated `MerkleMap`, v2→v3 store migration (`migrate_v2_to_v3`), proof/witness generators, and optional `mmap` `SlabBuilder` / `SlabPin` / `FrozenLeaf`.
- **`crates/protoarc-wire`** (depends on `protoarc-rule`, `protoarc-tree`, `buffa`, `buffa-descriptor` with `reflect`): Compiled schema table routing (`CompiledSchema` / `CompiledSchemaRegistry`), descriptor-guided `from_wire` / `to_wire_with_scheme` / `ProtoArcWireExt`, one-pass raw-bytes + descriptor v3 rooting (`root_from_wire`, `roots_from_wire`, `root_from_wire_with_scheme`), `BuffaTree`, `EncodingScheme` (`ExactScheme`, `CanonicalScheme`, `CosmosAdr027Scheme`, `ImplementationScheme`), `FrozenLeafExt::as_buffa_view` (under `mmap`), `descriptor_path` (`CanonicalFieldPath` resolution, overlap classification, edition-aware presence, reads/writes/removals, projection, `SchemaDigestIndex`), and `any` (`google.protobuf.Any` packing).
- **`crates/protoarc-build`**: Build-time `FileDescriptorSet` code generator emitting zero-allocation `NodeView<TreeHash>` implementations and `ProtoArcCompiled` helpers alongside `buffa-build` structs.
- **`crates/protoarc-cel`** (depends on `protoarc-tree`, `protoarc-wire`, `buffa-descriptor`, `buffa-types`, `cel-core`; generates `cel.expr`): `BuffaProtoRegistry` for `cel-core` over a `buffa_descriptor::DescriptorPool`, lazy `ProtoArcMessageValue`, reusable `CelProgram` + 16-shard root transposition `CelEvalCache`, structural `tree_hash`/`changed_paths` host functions (`protoarc_cel_extension`), conversions between `buffa_descriptor::Value`, `cel_core::Value` and `cel.expr.Value`, `CheckedExpr` and `Ast` in both directions, and checked-expression evaluation.
- **`crates/protoarc-c`**: Plain C interface to `protoarc` (`rlib`, `staticlib`, `cdylib`) for zero-copy read, `FieldDiff` drafts, and local fork (ABI 2).
- **`crates/protoarc-prost`**: Isolated `prost` / `prost-reflect` adapter (`ProstTree`) implementing `ProtoTree`, `RootedTree`, `NodeView`, and `WireCodec` (excluded from root `protoarc`).
- **`crates/protoarc-bench`**: Parameter-sweep multi-shape (`Wide`, `Deep`, `Blob`), multi-size (`S..XXXXL`), multi-backend comparison suite using `buffa-build` + `protoarc-build` generated structs.
- **Root `protoarc` crate**: Facade re-exporting `protoarc-rule`, `protoarc-tree`, and `protoarc-wire` (without pulling in `cel-core`, `prost`, or `protoarc-bench`).

## Select and drop

`ProtoArc::select(paths)`, `drop(paths)` and `apply(&Mask { select, drop })` map an arc to an arc in the same redaction mode, chain, and take wildcards (`[*]`) and ranges. `apply` runs in one pass: `select` keeps what its paths reach (an empty `select` keeps the whole message), then `drop` hides what its paths reach inside that. Positions always mean original positions; under `NONE`, chain on the returned `Selection` (not its bare arc), which records each shortened list's original length and placeholders. `nothing_set()` is decided by `select` alone, and a `drop` path naming an undeclared field or one in the unknown-field section is refused. The tree carries no schema, so the verbs take a `FieldKindTable` (`protoarc_wire::field_kinds` builds one from a descriptor). A kept value that is still `Cold` is an error unless a store is given (`*_hydrating`).

| Mode | A hidden value becomes | Root | Lists | When `select` reaches nothing set |
|---|---|---|---|---|
| `NONE` | omitted | a new root over what is kept | original indices, default placeholders before the last kept element | `Selection::nothing_set()`, empty message |
| `PLAIN_HASH` | a stub (kind and digest); a wholly hidden chunk is one chunk stub | unchanged | length kept, stubs at hidden positions | `nothing_set()`, every field a stub |
| `SALTED_HASH` | planned in core/E5.3.1 | | | |

Under `PLAIN_HASH` the unknown-field section has no stub form, so a mask that would hide a kept node's unknown fields is refused; a `select` under `PLAIN_HASH` therefore works only on arcs whose kept nodes carry no unknown fields, until the section has a digest form (a format change). Materializing a result to protobuf bytes (`protoarc-wire`) leaves stubs out, so stubbed lists re-index from 0 there.

## Documentation

- [`SPEC.md`](SPEC.md) — Workspace overview, data model, encoding schemes, and open items.
- [`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md) — Normative `protoarc:v3` rule specification and deterministic test vectors.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
