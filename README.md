# protoarc

> **Status: v2** — 4-crate layered workspace (`protoarc-rule` `#![no_std]` + `sha2` only, `protoarc-tree` `buffa`-free COW/store/map, `protoarc-wire` `buffa` interop + one-pass rooting + descriptor-guided paths, `protoarc-cel` CEL bridge) with compact unified `PAB3`/`PABB` layout, exact-bit floats, parameterized chunk-tree bytes, multi-algorithm roots, and pluggable `EncodingScheme`s.

## Workspace Layout

- **`crates/protoarc-rule`** (`#![no_std]`, `default = ["alloc"]`, `sha2` only): Read-only `NodeView<D>` interface, unified `BodyEncoder`, compact `body` / `PAB3` / `PABB` codec, exact-bit floats, parameterized `ChunkTreeConfig`, multi-algorithm `RuleHasher` / `HasherAlg`, `#![no_std]` proof/absence/update-witness verification, and normative [`SPEC.md`](crates/protoarc-rule/SPEC.md) + test vectors.
- **`crates/protoarc-tree`** (depends on `protoarc-rule`, `bytes`, `thiserror`, optional `memmap2`; **zero `buffa`**): Immutable COW `ProtoNode` / `ProtoArc`, per-algorithm on-demand hash cache (`OnceLock` SHA-256 fast path + `RwLock` extra algorithms), multi-algorithm `NodeRef::Cold(ColdRef)`, `BlockStore` / `MemStore` with direct-body verification on untrusted load and chunk-tree `PABR`/`PABN`/`PABL` blocks, 4-ary `MerkleCollection`, encapsulated `MerkleMap`, proof/witness generators, and optional `mmap` `SlabBuilder` / `SlabPin` / `FrozenLeaf`.
- **`crates/protoarc-wire`** (depends on `protoarc-rule`, `protoarc-tree`, `buffa`, `buffa-descriptor`, `buffa-reflect`): Descriptor-guided `from_wire` / `to_wire_with_scheme` / `ProtoArcWireExt`, one-pass raw-bytes + descriptor v2 rooting (`root_from_wire`, `roots_from_wire`, `root_from_wire_with_scheme`) without building `ProtoNode`, `EncodingScheme` (`ExactScheme`, `CanonicalScheme`, `CosmosAdr027Scheme`, `ImplementationScheme`), and `FrozenLeafExt::as_buffa_view` (under `mmap`).
- **`crates/protoarc-wire`** also holds `descriptor_path` (descriptor-guided `CanonicalFieldPath` resolution, distinct from the structural `protoarc_tree::path`, overlap classification, edition-aware presence, reads, writes, removals, projection, `SchemaDigestIndex`) and `any` (`google.protobuf.Any` packing for `DynamicMessage` and generated messages).
- **`crates/protoarc-cel`** (depends on `protoarc-wire`, `buffa-reflect`, `buffa-types`, `cel-core`; generates `cel.expr`): `BuffaProtoRegistry` for `cel-core` over a `buffa_reflect::DescriptorPool`, conversions between `buffa_reflect::Value`, `cel_core::Value` and `cel.expr.Value`, `CheckedExpr` and `Ast` in both directions, and checked-expression evaluation.
- **Root `protoarc` crate**: Facade re-exporting `protoarc-rule`, `protoarc-tree`, and `protoarc-wire` (not `protoarc-cel`, so the facade does not pull in `cel-core`).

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
- [`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md) — Normative `protoarc:v2` rule specification and deterministic test vectors.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
