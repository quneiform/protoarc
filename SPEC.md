# `protoarc` Specification (commitment format v3)

Status: **v3, unreleased** (aligned with `quneiform/protoarc#3`, `quneiform/protoarc#1`, and Qune 0.5; MSRV `1.88`). protoarc is `0.2.0-pre.1` until format v3 is released once as `0.2.0` (after core/E5.3.1), so a consumer requiring `^0.1` cannot pick up the unreleased format.

---

## 1. Crate Architecture

`protoarc` is structured as a 4-crate layered Cargo workspace with an optional root `protoarc` facade (which re-exports the first three):

1. **`protoarc-rule`** (`crates/protoarc-rule`, `#![no_std]`, `alloc` default feature, `sha2` only):
   - Normative specification ([`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md)) and deterministic test vectors.
   - Read-only `NodeView<D>` visitor interface and unified `BodyEncoder` driving `hash_node`, `hash_node_dyn`, and `encode_node_block`.
   - Compact unified body (`PA3M` / `PA3B` stored blocks whose body equals hash-input body), minimal LEB128 varints, 1-byte kind tags, exact-bit floats, literal domain tags in hasher input only, parameterized chunk-tree hashing, list collections (repeated fields above 16 elements as 4-ary Merkle collections with their length, built by the body encoder itself so every `NodeView` gets them), multi-algorithm parameterization (`HashAlgorithm::Sha256 = 1` + extensible `AlgorithmId` / `RuleHasher` / `HasherAlg`), and `#![no_std]` (+ `alloc`) proof and update-witness verifiers.
2. **`protoarc-tree`** (`crates/protoarc-tree`, zero `buffa` dependency):
   - Immutable structurally shared `ProtoNode` / `ProtoArc`, single-rebuild batched COW `fork`, `select` / `drop` / `apply(Mask)` (core/E5.2.1), per-algorithm on-demand hash cache (`OnceLock` SHA-256 fast path + `RwLock` extra algorithms, plus every digest of each list collection, so a fork re-hashes only the changed leaves and the nodes above them), multi-algorithm `NodeRef::Cold(ColdRef)` and `FieldValue::ColdRepeated(ColdCollection)` (a list collection loaded by its root and length; an element read or edit hydrates it, `ColdView` reads one element through `height + 2` blocks).
   - Fallible `BlockStore` / `MemStore` storing message `PA3M`, bucket `PA3B`, list collection `PA3C`/`PA3N`/`PA3S` and chunk-tree `PA3R`/`PA3I`/`PA3L` blocks with direct `alg.hash_body(kind, &bytes[4..]) == expected` verification before decoding; a format v2 block is refused by its magic, naming the version.
   - `migrate_v2_to_v3` (core/E5.1.2): walks a format v2 store (any `BlockStore`, including a sealed slab directory opened with `MmapSealedStore::open`) from given roots, verifies every v2 block under the v2 tags, rebuilds the same values under format v3 with the hash algorithm and chunk configuration the caller names, and returns the old-root → new-root map. The destination may be the source store. Its private `migrate::v2` module is the only format v2 reader in protoarc; it goes when no supported consumer holds v2 stores (core/E5.F7).
   - Balanced 4-ary `MerkleCollection`, encapsulated persistent `MerkleMap`, proof/witness generators, and optional `mmap` `SlabBuilder` / `SlabPin` / `FrozenLeaf`.
3. **`protoarc-wire`** (`crates/protoarc-wire`, depends on `protoarc-rule`, `protoarc-tree`, `buffa`, `buffa-descriptor` with `reflect`):
   - Descriptor-guided `from_wire`, `from_wire_with_scheme`, `to_wire_with_scheme`, `from_wire_raw`, `to_wire_raw`, `ProtoArcWireExt`, and `FrozenLeafExt::as_buffa_view` (under `mmap`).
   - One-pass raw-bytes + `MessageDescriptor` v3 rooting (`root_from_wire`, `roots_from_wire`, `root_from_wire_with_scheme`) implementing `NodeView` over borrowed `&[u8]` slices without constructing a `ProtoNode` tree; a list's elements are gathered across the message first, so Exact bytes whose unpacked elements are not consecutive give the same list collection root.
   - `BuffaTree` (and `ProstTree` in `protoarc-prost`) take a `TreeDesc` when built and hash through the same `NodeView` encoder, so they compute the same v3 roots.
   - Built-in `EncodingScheme`s: `ExactScheme`, `CanonicalScheme`, `CosmosAdr027Scheme`, `ImplementationScheme`, plus custom caller implementations.
   - `descriptor_path`: descriptor-guided field paths over `buffa_descriptor::DynamicMessage`. `resolve_field_path` turns numbered `PathElement`s (the Rust form of protoarc's own `protoarc.FieldPathElement`, generated from `proto/protoarc/path.proto`; its subscript is `protoarc_rule::Subscript`, with optional name/type/key/value cross-checks) into a typed `CanonicalFieldPath`, narrowing map keys to the descriptor key kind. `protoarc.FieldPath` keeps `buf.validate.FieldPath`'s field numbers 1-10, types and explicit presence, so bytes written under either decode under the other and re-encode byte-identically; it adds a wildcard (11) and an `IndexRange` (12). Wildcards and ranges resolve (they are for masks), and every read, write, removal, projection and overlap check here refuses them with `PathError::InexactSubscript`; `parse_field_path` reads the numbered text form `Display` prints (`acme.Order#5[*]`, `#5[2..5]`, `#5[2..=4]`, `#5[-10..]`). Also `classify_overlap` (disjoint, identical, ancestor/descendant, oneof sibling, list index shift), edition-aware `field_supports_presence` / `dynamic_has_field` (exact-bit defaults, so `-0.0` is present), `read_at_path`, `read_for_expr`, `write_at_path` (implicit defaults never vivify an unset message unless a real oneof arm or map entry must be selected), `remove_at_path`, index-preserving `project_message`, `SchemaDigestIndex` (shared copy-on-write name-to-descriptor-bytes map), and conversions to and from the structural `protoarc_rule::FieldPath`. It is named `descriptor_path` so it is not confused with the structural `protoarc_tree::path`, which the facade re-exports as `protoarc::path`.
   - `any`: `google.protobuf.Any` packing for `DynamicMessage` and generated messages under `type.googleapis.com/`.
4. **`protoarc-cel`** (`crates/protoarc-cel`, depends on `protoarc-wire`, `buffa`, `buffa-descriptor`, `buffa-types`, `cel-core`; generates `cel.expr` from `proto/`):
   - `BuffaProtoRegistry`: `cel-core` type resolution and message construction over a `buffa_descriptor::DescriptorPool`, including well-known types and wrappers.
   - Value conversions between `buffa_descriptor::Value`, `cel_core::Value` and `cel.expr.Value` (`decode_value_at_path` converts against the terminal field of a `CanonicalFieldPath`), `cel.expr.CheckedExpr` and `cel_core::Ast` in both directions, and `eval_checked_expr`. `CEL_EXPR_FDS` holds the compiled descriptor set.

---

## 2. Core Data Model

- **`TreeHash`**: `(AlgorithmId, [u8; 32])`, with `HashAlgorithm::Sha256 = 1` (`#[non_exhaustive]`).
- **`NodeKind`**: `Message = 0` (`protoarc:v3:message` / `PA3M`), `Bucket = 1` (`protoarc:v3:bucket` / `PA3B`).
- **`NodeRef`**: `Hot(Arc<ProtoNode>)` or `Cold(ColdRef)` carrying one `TreeHash` per algorithm in use.
- **`FieldValue`**: `Scalar`, `Bytes(bytes::Bytes)`, `ColdBytes(ColdRef)`, `String(Arc<str>)`, `ColdString(ColdRef)`, `Message(NodeRef)`, `Repeated(Arc<[FieldValue]>)`, `Map(Arc<BTreeMap<MapKey, FieldValue>>)`, `ColdRepeated(ColdCollection)`.
- **`TreeDesc`** (`PATD`, version 2): the hash algorithm and chunk configuration a stored tree was built with, plus the list collection threshold and chunk size (format constants; any other value, and version 1, which describes a format v2 tree, are refused).
- **Explicit presence**: Default scalar/empty values stored in `ProtoNode::fields` are preserved and hashed distinctly from absent fields. `from_wire` and `root_from_wire` drop implicit-presence defaults and empty lists/maps using descriptor presence rules.

---

## 3. Structural Tree-Hash Rules (commitment format v3)

See [`crates/protoarc-rule/SPEC.md`](crates/protoarc-rule/SPEC.md) for the normative byte-level specification and hex vectors:
- `hash_input = domain_tag || body` and `stored_block = magic || body` (`PA3M` / `PA3B`), sharing the exact same `body` (`c:varint field{c} u:varint unknown{u}`).
- A repeated field with more than `COLLECTION_THRESHOLD` (16) elements enters its parent's body as `0x10 || varint(len) || list_root`, a 4-ary Merkle collection over message digests or chunks of 16 scalar/small elements (`crates/protoarc-rule/SPEC.md` §4.3, with the measurement that chose 16 and 16).
- Exact-bit floats (`f32::to_bits()`, `f64::to_bits()`).
- Values `<= inline_bytes_threshold` stay inline in `body`; larger `bytes`/`string` values enter as a 32-byte chunk-tree root (`BytesTree`/`StringTree`) with distinct leaf (`:leaf`), internal node (`:node`), and length-committed root tags.
- Within a single root calculation, all child messages, chunk trees, and collections use the same algorithm. SHA-256 (`AlgorithmId` 1) and BLAKE3 (`AlgorithmId` 2, proposed on `quneiform/protoarc#3`) are named.
- Every tree has a redaction mode, fixed when it is created and named in each node's domain tag, block magic and `TreeDesc` (core/E5.1.1): `NONE` (the format above) or `PLAIN_HASH`, which commits every field entry, inline list element, collection chunk and map entry through its own digest so that any of them can become a stub (`FieldValue::Stub`) without changing the root, and proofs carry siblings as digests only (`crates/protoarc-rule/SPEC.md` §4.4).

---

## 4. Wire Encoding Schemes (`EncodingScheme`)

- **`ExactScheme` (`protoarc.encoding.Exact` `1.0.0`)**: Accepts any well-formed protobuf wire encoding (allowing message-level unknown fields; rejecting unknown fields inside map entries and invalid UTF-8).
- **`CanonicalScheme` (`protoarc.encoding.Canonical` `1.0.0`)**: Enforces the 8 canonical encoding rules in a single descriptor-guided pass (ascending fields, minimal varints with 10-byte negative `int32`/enum, packed repeated scalars, descriptor-driven presence with `+0.0` as the only implicit float/double default, sorted maps with both key and value written, at most one `oneof` member, valid UTF-8 strings, opaque `bytes`/`Any.value`, and no unknown fields).
- **`CosmosAdr027Scheme` (`protoarc.encoding.CosmosAdr027` `1.0.0`)**: Enforces Cosmos ADR-027 rules, omits `-0.0` for implicit-presence floats/doubles, rejects unknown fields, and rejects map fields.
- **`ImplementationScheme` (`protoarc.encoding.Implementation` `1.0.0`)**: Parameterized by `(ecosystem, package, versions: Option<PackageVersionRange>, options: Vec<String>)`. Verified for `("cargo", "buffa", [0.9.0, 0.10.0), [])`; unverified packages, ranges, or options return `SchemeError::Unsupported`. Version ranges are stability statements earned with real release vectors, never inferred.
- **Custom schemes**: Callers may implement `EncodingScheme` directly.

---

## 5. Open / Unsettled Items (`quneiform/protoarc#3`)

The following four design items remain explicitly unsettled and parameterized rather than frozen in `protoarc-rule`:
1. Chunk size, chunk-tree arity, and inline-bytes threshold (`ChunkTreeConfig` has no `Default` in `protoarc-rule`).
2. Keyed map internal structure (`MerkleMap` and `KeyedMap*` proofs are encapsulated and provisional).
3. Naming of hash algorithms beyond SHA-256 and BLAKE3 (`HashAlgorithm` defines `Sha256 = 1` and `Blake3 = 2`; BLAKE3's id is proposed on `quneiform/protoarc#3`).
4. Wire layout of proofs and witnesses (Rust structs only; no serialized wire format frozen).
