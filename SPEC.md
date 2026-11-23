# `protoarc` Specification (v0.1)

Status: **v0.1** (aligned with Qune 0.5 / architecture rev 12; independent crate with zero dependency on `qune`, MSRV `1.88`).

---

## 1. Purpose

Systems that evaluate standing derivations, speculative previews, and versioned snapshots over large protobuf values (CAD/IFC models, 3D scenes, financial deployments) pay a high cost when every edit clones or re-serializes whole messages.

`protoarc` models each protobuf message as an **immutable, structurally shared, content-addressed field tree** (`ProtoArc`) built alongside `buffa`:

```text
fork(prior: &ProtoArc, diff: &FieldDiff) -> Result<ProtoArc, ArcError>
```

`fork` batches all edits in `diff`, copies and hashes each touched node along the modified paths once, shares all untouched subtrees via `Arc` (hot) or `TreeHash` (cold), and yields a deterministic structural root hash.

---

## 2. Core Data Model

### 2.1 `ProtoArc` and `ProtoNode`

```rust
pub struct TreeHash {
    algorithm: HashAlgorithm, // HashAlgorithm::Sha256 = 1
    bytes: [u8; 32],
}

pub enum NodeKind {
    Message = 0, // domain tag: protoarc:v2:message
    Bucket = 1,  // domain tag: protoarc:v2:bucket
}

pub enum NodeRef {
    /// In-memory structurally shared node (O(1) clone, O(1) ptr_eq).
    Hot(Arc<ProtoNode>),
    /// Content-addressed reference to a node in a BlockStore (not yet hydrated).
    Cold(TreeHash),
}

pub struct ProtoNode {
    kind: NodeKind,
    tree_hash: TreeHash,
    /// Fields keyed by protobuf field number, in ascending order.
    fields: BTreeMap<u32, FieldValue>,
    /// Preserved unknown fields in wire order for faithful raw round-trips.
    unknown: Vec<UnknownField>,
}
```

`FieldValue` distinguishes:
- **Scalar** (`Bool`, `Int32`, `Int64`, `Uint32`, `Uint64`, `Float`, `Double`, `Enum`).
- **Bytes** (`bytes::Bytes` — unified inline buffer or zero-copy `SlabPin`-backed slice via `Bytes::from_owner` under `feature = "mmap"`).
- **String** (`Arc<str>`).
- **Message** (`NodeRef` — hot `Arc<ProtoNode>` or cold `TreeHash`).
- **Repeated** (`Arc<[FieldValue]>`).
- **Map** (`Arc<BTreeMap<MapKey, FieldValue>>` — `O(1)` clone when editing sibling fields).

### 2.2 Explicit Presence & Schema Normalization

- `ProtoNode` models **explicit field presence** (aligned with Protobuf Edition 2023 / `proto3 optional`): a default value (`0`, `false`, `""`, `b""`) stored in `fields` is preserved and hashed distinctly from an absent field.
- Schema-guided decoding (`ProtoArc::from_wire`) uses the `MessageDescriptor` to drop implicit-presence default values and empty lists/maps, merge repeated singular sub-messages, and reject unknown fields inside map entries.
- `ProtoArc::fork` removes a field when `EditOp::Set` receives an empty `Repeated` or `Map`, matching the behavior of removing the last element.

---

## 3. Structural Tree-Hash Rules (`protoarc:v2`)

Standard protobuf wire encoding is not canonical. `protoarc` defines a single deterministic `TreeHash` over `ProtoNode`:

1. **Domain separation**:
   - Message node: `b"protoarc:v2:message"`
   - Internal 4-ary collection bucket node: `b"protoarc:v2:bucket"`
   - Collection root wrapper (`MerkleCollection`): `b"protoarc:v2:collection"` committing to `(len: u64_le, opt_root_hash)`
   - `bytes` leaf: `b"protoarc:v2:bytes"` (`SHA256(tag || len_u64_le || bytes)`)
   - `string` leaf: `b"protoarc:v2:string"` (`SHA256(tag || len_u64_le || utf8_bytes)`)
   - Unknown section: `b"protoarc:v2:unknown"`
2. **Exact-bit floats**: `Float` and `Double` scalars are hashed by exact IEEE-754 bits (`to_bits()`). There is no `-0.0` or NaN payload folding.
3. **Leaf digests for `bytes` and `string`**: Every `Bytes` and `String` field enters its parent node hash as `(kind_tag, algorithm_tag, leaf_digest[32])`. Sibling `Bytes`/`String` fields in `FieldProof` carry their 32-byte `ProofValue::BytesDigest` / `StringDigest` rather than raw payloads, and editing a sibling scalar reuses cached leaf digests without re-reading large leaves.
4. **Field ordering**: Known fields are hashed in ascending protobuf field-number order.
5. **Map ordering**: Map entries are hashed in canonical sorted `MapKey` order (`Bool`: `false < true`, signed/unsigned integers numerically ascending, `String` bytewise UTF-8).
6. **Unknown fields**: Unknown fields are hashed in wire order as `(field_number, wire_type, len, raw_bytes)` in the optional `protoarc:v2:unknown` section.
7. **Sub-message sharing**: A `Message` field contributes `(0x04, algorithm_tag, child_hash[32])`, so `Hot(Arc<ProtoNode>)` and `Cold(TreeHash)` produce the **exact same parent hash**.

---

## 4. Pluggable Wire Encoding Schemes (`EncodingScheme`)

Because protobuf wire bytes are not unique, `protoarc` separates wire verification and encoding into `EncodingScheme` implementations over `MessageDescriptor`:

- **`ExactScheme` (`protoarc.encoding.Exact` `1.0.0`)**: Accepts any well-formed protobuf wire encoding (allowing unknown fields at message level, rejecting unknown fields inside map entries and invalid UTF-8). Encodes `ProtoNode` using the descriptor (`encode_node`).
- **`CanonicalScheme` (`protoarc.encoding.Canonical` `1.0.0`)**: Enforces the 8 canonical rules in a single descriptor-guided pass (ascending field numbers, minimal varints with 10-byte two's complement negative `int32`/enum, packed repeated scalars, descriptor-driven presence where implicit-presence `float`/`double` default is all-bits-zero `+0.0` only so `-0.0` and NaN bit patterns are written as-is, sorted maps with both key and value always present, at most one `oneof` member, valid UTF-8 strings, opaque `bytes`/`Any.value`, and no unknown fields). Every input accepted by `CanonicalScheme::check` also passes `ExactScheme::check` and is an exact fixed point of `CanonicalScheme::encode_node` and `CanonicalScheme::encode`.
- **`CosmosAdr027Scheme` (`protoarc.encoding.CosmosAdr027` `1.0.0`)**: Enforces Cosmos ADR-027 deterministic protobuf rules, omits `-0.0` for implicit-presence floats/doubles (matching gogoproto), rejects unknown fields, and **rejects map fields** per ADR-027.
- **Custom schemes**: Callers may implement `EncodingScheme` directly.

---

## 5. `FieldMask`, Diffs, and Merkle Collections

- **Field paths**: Numbered `FieldPath` (`field_number` + optional `Subscript::Index` or `Subscript::Key`, matching `buf.validate.FieldPath`), giving `O(depth)` lookup without string parsing.
- **`FieldMask` intersection**: `diff.intersects(mask)` runs in `O(|diff| * |mask|)` without walking untouched subtrees; `arc.project(mask)` collapses untouched child messages to `Cold(TreeHash)`.
- **4-ary `MerkleCollection`**: `build_4ary_merkle_tree(leaves)` wraps `{ root, len }` in a `MerkleCollection` using `NodeKind::Bucket` internal nodes (`1..=4`) and bounds-checked `merkle_4ary_path`, preventing `[]` vs `[empty]` and height collisions.

---

## 6. `buffa` Interop, `BlockStore`, and Frozen-Leaf `mmap`

### 6.1 Wire Interop
- `ProtoArc::from_wire(&desc, bytes)` / `ProtoArc::from_wire_with_scheme(&scheme, &desc, bytes)`
- `ProtoArc::to_wire_with_scheme(&scheme, &desc)` / `scheme.encode_node(&desc, node)`
- `from_wire_raw(bytes)` / `to_wire_raw(&arc)` for schemaless unknown-only wire round-trips.

### 6.2 `BlockStore` & `PAB3` Block Format
- `BlockStore` is fallible (`Result<..., StoreError>`) and object-safe (`&dyn BlockStore`) with `get`, `put`, and `contains`.
- `PAB3` blocks encode `NodeKind`, strictly ascending field numbers, strictly ascending uniform-type map keys, and reject nested collections.
- `DecodeOptions::untrusted()` verifies block hashes; `DecodeOptions::trusted()` skips SHA-256 hashing and constructs nodes with the requested hash directly. `hydrate_path` reuses known ancestor hashes without rehashing.

### 6.3 Frozen-Leaf `mmap` (`feature = "mmap"`, optional)
- `SlabBuilder` writes 8-byte-aligned leaves (with little-endian `push_f64_slice` / `push_u64_slice`) and seals them into a read-only `SlabPin` (`PROT_READ`).
- `SlabBuilder::new()` marks its unlinked temp inode read-only; `SlabBuilder::at_path(p)` leaves caller file permissions unchanged.
- `SlabPin::leaf` bounds every `LeafRef` against `logical_len` (never exposing internal empty-slab padding).
- `FrozenLeaf::into_bytes` produces a zero-copy `bytes::Bytes` via `Bytes::from_owner`; `as_buffa_view` borrows zero-copy `buffa::MessageView<'a>` slices directly from the `SlabPin`.
