# protoarc

> **Status: v0.1** — immutable copy-on-write protobuf field tree with algorithm-tagged structural `TreeHash`es (`protoarc:v2`), explicit field presence, always-on `buffa` + `buffa-reflect` descriptor-guided decoding and pluggable encoding schemes, domain-separated 4-ary `MerkleCollection`s, compact Merkle inclusion proofs, and optional read-only `mmap` slabs.

`protoarc` provides an `Arc`-like persistent value abstraction (`ProtoArc`) for structured protobuf-shaped trees:

- **`O(1)` clone & batched copy-on-write `fork(prior, diff)`**: Cloning a `ProtoArc` is `O(1)`. Applying a `FieldDiff` batches all edits so each touched node along the `O(depth)` spine is rebuilt and hashed once per `fork()` call while untouched sub-messages and `Arc<BTreeMap<..>>` maps share their exact `Arc` pointers.
- **Explicit field presence**: Setting a field to a default value (`0`, `false`, `""`, `b""`) keeps it explicitly present in `ProtoNode::fields`, distinct from `EditOp::Remove` (aligned with Protobuf Edition 2023 / `proto3 optional`). `from_wire` uses the schema descriptor to drop implicit-presence defaults and empty lists/maps.
- **`O(1)` subtree equality**: Two trees compare subtrees by `Arc::ptr_eq` (hot) or algorithm-tagged `TreeHash` (cold / dehydrated).
- **Always-on `buffa` + `buffa-reflect` interop & pluggable `EncodingScheme`s**: `ProtoArc::from_wire(&desc, bytes)` and `ProtoArc::from_wire_with_scheme(&scheme, &desc, bytes)` decode protobuf wire bytes in a single descriptor-guided pass into `BTreeMap`-ordered `ProtoNode`s (merging repeated singular sub-messages and rejecting unknown fields inside map entries). Built-in schemes (`ExactScheme`, 8-rule `CanonicalScheme`, `CosmosAdr027Scheme`) implement `check`, `encode` (over `DynamicMessage`), and `encode_node` (over `ProtoNode + MessageDescriptor`). `from_wire_raw` / `to_wire_raw` handle unknown-only schemaless wire round-trips.
- **`FieldPath` & `FieldMask` projection**: Numbered paths (`field_number` + optional repeated `Index` or typed `MapKey`, matching `buf.validate.FieldPath`) support `O(|diff| * |mask|)` mask intersection and `project(mask)` (collapsing untouched child messages to `NodeRef::Cold(TreeHash)`).
- **Native 4-ary `MerkleCollection` (`merkle_collection`)**: `build_4ary_merkle_tree` wraps `{ root, len }` in a `MerkleCollection` whose root commits to leaf count (`protoarc:v2:collection`) and uses domain-separated internal bucket nodes (`protoarc:v2:bucket`, field numbers `1..=4`), delivering bounds-checked `merkle_4ary_path`, `O(log_4 N)` COW `fork_leaf`, and `O(log_4 N)` `CollectionProof`s.
- **Unified `bytes::Bytes` & frozen-leaf `mmap` (optional `feature = "mmap"`)**: `FieldValue::Bytes(bytes::Bytes)` holds both inline buffers and zero-copy `SlabPin`-backed slices (`FrozenLeaf::into_bytes` via `Bytes::from_owner`). `SlabPin` provides 8-byte-aligned read-only (`PROT_READ`) `&[u8]` / `&[f64]` / `&[u64]` slices and zero-copy `FrozenLeaf::as_buffa_view<'a, M: buffa::MessageView<'a>>()`.

## Merkle Encoding (v2 Layout)

`protoarc` computes an algorithm-tagged (`HashAlgorithm::Sha256`) **structural tree hash** (`TreeHash`) over each `ProtoNode`. `TreeHash` hashes the decoded structural tree — **never** raw protobuf wire bytes.

### 1. `ProtoNode` Hash (4-Part Domain-Separated Layout)
Every `ProtoNode` hashes the following 4-part sequence:

```text
TreeHash(ProtoNode) = Sha256(
  1. domain_tag     : b"protoarc:v2:message" | b"protoarc:v2:bucket",
  2. field_count    : u64_le(fields.len()),
  3. sorted_fields  : for (field_number: u32_le, kind_tag: u8, payload) in fields (ascending field_number),
  4. unknown_section: if !unknown.is_empty() {
                        (b"protoarc:v2:unknown", u64_le(unknown.len()),
                         [(field_number: u32_le, wire_type: u8, u64_le(len), raw_bytes), ...])
                      }
)
```

- **Exact-bit floats**: `float` and `double` scalars are hashed by exact IEEE-754 bits (`to_bits()`, no `-0.0` or NaN payload folding). Under `CanonicalScheme`, implicit-presence float/double default is all-bits-zero (`+0.0`) only; `-0.0` and distinct NaN payloads are written as-is.
- **Leaf digests for `bytes` and `string`**: `FieldValue::Bytes` and `FieldValue::String` always enter the parent node hash as their 32-byte domain-separated SHA-256 (`protoarc:v2:bytes` / `protoarc:v2:string`), so editing a scalar beside a large `Bytes` leaf reuses the cached leaf digest without re-reading or re-hashing the leaf, and sibling `Bytes`/`String` fields in `FieldProof` carry 32-byte digests instead of raw payloads.
- **Sub-message sharing**: a `FieldValue::Message` contributes `(kind_tag = 0x04, algorithm_tag: u8, child_hash[32])`, so `NodeRef::Hot(Arc<ProtoNode>)` and `NodeRef::Cold(TreeHash)` produce the **exact same parent `TreeHash`**.
- **Kind tags**: `0x01` Scalar, `0x02` Bytes (by digest), `0x03` String (by digest), `0x04` MessageRef, `0x05` Repeated, `0x06` Map (canonical sorted `MapKey` order).

### 2. `FieldProof` Step (Compact Witness)
Each level of a Merkle inclusion proof (`ProofStep` in `src/proof.rs`) reconstructs one `ProtoNode` bottom-up from the proven leaf to the root `TreeHash`:

```text
ProofStep = (
  kind                : NodeKind,                    // Message | Bucket
  step                : PathStep,                    // (field_number, optional Index | MapKey)
  sibling_fields      : BTreeMap<u32, ProofValue>,   // Message/Bytes/String siblings collapsed to 32-byte digests
  collection_siblings : CollectionSiblings,          // Repeated { prefix, suffix } | Map { entries } | None
  unknown             : Vec<UnknownField>,           // preserved unknown fields of this node
)
```

### 3. Wide Collections (`MerkleCollection`)
For wide collections, `build_4ary_merkle_tree(leaves)` returns a `MerkleCollection { root, len }` whose `tree_hash()` commits to `(b"protoarc:v2:collection", len, inner_root_hash)` and whose internal bucket nodes use `NodeKind::Bucket` (`b"protoarc:v2:bucket"`). This prevents collisions between `[]` vs `[empty]` and across different tree heights while giving `O(log_4 N)` copy-on-write forks and `O(log_4 N)` `CollectionProof`s.

## Decode Safety, `BlockStore`, & Trusted vs. Untrusted Modes

`BlockStore` is fallible (`Result<..., StoreError>`) and object-safe (`&dyn BlockStore`), with `contains` used during `dehydrate` to avoid cloning existing blocks.

Block decoding (`PAB3` format via `decode_node_block_with`, `ProtoArc::from_cold_with`, `ProtoArc::hydrate_path_with`) is configured via `DecodeOptions`:

- **Bounds & structural invariants are always enforced** in every mode: length-vs-buffer checks, strictly ascending field numbers and map keys, and rejection of nested collections (invalid protobuf shapes).
- **`max_depth: Option<usize>`** (default `Some(DEFAULT_MAX_DECODE_DEPTH)` = `Some(64)`): configurable recursion cap.
- **`DecodeOptions::untrusted()`** *(default)*: `max_depth = Some(64)`, `verify_hash = true` (recomputes and verifies decoded `TreeHash` against the requested block hash).
- **`DecodeOptions::trusted()`**: `max_depth = Some(64)`, `verify_hash = false` (skips SHA-256 hashing and constructs the node with the requested hash directly).

## Implemented vs. Planned

| Feature | Status |
|---|---|
| `ProtoArc`, `ProtoNode`, batched `fork`, `FieldPath`/`FieldMask`, `project` | Implemented |
| Algorithm-tagged `TreeHash` (`protoarc:v2`, exact-bit floats, leaf digests) | Implemented |
| Always-on `buffa` + `buffa-reflect` single-pass `from_wire` & `EncodingScheme` (`Exact`, `Canonical`, `CosmosAdr027`) | Implemented |
| Domain-separated 4-ary `MerkleCollection` (`build_4ary_merkle_tree`, `merkle_4ary_path`) | Implemented |
| Fallible object-safe `BlockStore` (`MemStore`), `PAB3` blocks, `dehydrate` / `from_cold` / `hydrate_path` | Implemented |
| Compact Merkle `FieldProof` / `CollectionProof` + verifiers | Implemented |
| Optional `feature = "mmap"` 8-byte-aligned `SlabPin` / `FrozenLeaf` + zero-copy `bytes::Bytes` & `as_buffa_view` | Implemented |
| `no_std + alloc` verifier build | Planned |

## Non-goals

- **No network or async I/O inside field getters.** `ProtoArc` reads are synchronous over local memory or a local `BlockStore`.
- **No cross-object orchestration or in-place mutation.** `ProtoArc` values are immutable; change propagation belongs to the caller/manifold.
- **No replacement for an ordered Posit log.** `ProtoArc` is a materialized state value at a cut, not a journal.

## Documentation

- [`SPEC.md`](SPEC.md) — Target design, data model, tree-hash rules, encoding schemes, `buffa` interop, and frozen-leaf `mmap` notes.
- [`paper/protoarc.md`](paper/protoarc.md) / [`paper/protoarc.pdf`](paper/protoarc.pdf) — 2-page technical paper describing the data model, Merkle encoding, `buffa` interop, and preliminary evaluation.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
