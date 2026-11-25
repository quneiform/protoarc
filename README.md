# protoarc

> **Status: v2** — 3-crate layered workspace (`protoarc-rule` `#![no_std]` + `sha2` only, `protoarc-tree` `buffa`-free COW/store/map, `protoarc-wire` `buffa` interop + one-pass rooting) with compact unified `PAB3`/`PABB` layout, exact-bit floats, parameterized chunk-tree bytes, multi-algorithm roots, and pluggable `EncodingScheme`s.

## Workspace Layout

- **`crates/protoarc-rule`** (`#![no_std]`, `default = ["alloc"]`, `sha2` only): Read-only `NodeView<D>` interface, unified `BodyEncoder`, compact `body` / `PAB3` / `PABB` codec, exact-bit floats, parameterized `ChunkTreeConfig`, multi-algorithm `RuleHasher` / `HasherAlg`, `#![no_std]` proof/absence/update-witness verification, and normative [`SPEC.md`](crates/protoarc-rule/SPEC.md) + test vectors.
- **`crates/protoarc-tree`** (depends on `protoarc-rule`, `bytes`, `thiserror`, optional `memmap2`; **zero `buffa`**): Immutable COW `ProtoNode` / `ProtoArc`, per-algorithm on-demand hash cache (`OnceLock` SHA-256 fast path + `RwLock` extra algorithms), multi-algorithm `NodeRef::Cold(ColdRef)`, `BlockStore` / `MemStore` with direct-body verification on untrusted load and chunk-tree `PABR`/`PABN`/`PABL` blocks, 4-ary `MerkleCollection`, encapsulated `MerkleMap`, proof/witness generators, and optional `mmap` `SlabBuilder` / `SlabPin` / `FrozenLeaf`.
- **`crates/protoarc-wire`** (depends on `protoarc-rule`, `protoarc-tree`, `buffa`, `buffa-descriptor`, `buffa-reflect`): Descriptor-guided `from_wire` / `to_wire_with_scheme` / `ProtoArcWireExt`, one-pass raw-bytes + descriptor v2 rooting (`root_from_wire`, `roots_from_wire`, `root_from_wire_with_scheme`) without building `ProtoNode`, `EncodingScheme` (`ExactScheme`, `CanonicalScheme`, `CosmosAdr027Scheme`, `ImplementationScheme`), and `FrozenLeafExt::as_buffa_view` (under `mmap`).
- **Root `protoarc` crate**: Facade re-exporting `protoarc-rule`, `protoarc-tree`, and `protoarc-wire`.

## Documentation

- [`SPEC.md`](SPEC.md) — Workspace overview, data model, encoding schemes, and open items.
- [`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md) — Normative `protoarc:v2` rule specification and deterministic test vectors.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
