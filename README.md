# protoarc

> **Status: v0.1** — immutable copy-on-write protobuf field tree with algorithm-tagged structural `TreeHash`es, explicit field presence, always-on `buffa` + `buffa-reflect` descriptor-guided decoding, native 4-ary Merkle collections, Merkle inclusion proofs, and optional read-only `mmap` slabs.

`protoarc` provides an `Arc`-like persistent value abstraction (`ProtoArc`) for structured protobuf-shaped trees:

- **`O(1)` clone & fork**: Forking an earlier tree shares untouched sub-messages by `Arc` pointer in memory and by algorithm-tagged 32-byte structural `TreeHash` on disk (`BlockStore`).
- **Granular copy-on-write (`fork(prior, diff)`)**: Applying a `FieldDiff` clones only the `O(depth)` spine along edited `FieldPath`s; untouched siblings keep their exact `Arc` pointers.
- **Explicit field presence**: Setting a field to a default value (`0`, `false`, `""`, `b""`) keeps it explicitly present in `ProtoNode::fields`, distinct from `EditOp::Remove` (aligned with Protobuf Edition 2023 / `proto3 optional`).
- **`O(1)` subtree equality**: Two trees compare subtrees by `Arc::ptr_eq` (hot) or algorithm-tagged `TreeHash` (cold / dehydrated).
- **Always-on `buffa` + `buffa-reflect` interop**: `ProtoArc::from_wire(&desc, bytes)` decodes protobuf wire bytes via `buffa_reflect::DynamicMessage` into structured `ProtoNode`s so two wire-reordered encodings of the same message produce identical `ProtoNode`s and identical `TreeHash`es. `from_wire_raw` remains available for schemaless lossless byte-preserving round-trips (without wire-order canonicalization).
- **`FieldPath` & `FieldMask` projection**: Numbered paths (`field_number` + optional repeated `Index` or typed `MapKey`, matching `buf.validate.FieldPath`) support `O(|diff|)` mask intersection and `project(mask)` (collapsing untouched child messages to `NodeRef::Cold(TreeHash)`).
- **Native 4-ary Merkle collections (`merkle_collection`)**: `build_4ary_merkle_tree` and `merkle_4ary_path` group leaf `ProtoNode`s into balanced 4-ary `ProtoNode` buckets (field numbers `1..=4`), delivering `O(log_4 N)` COW `fork` and `O(log_4 N)` `FieldProof`s out of the box.
- **Frozen-leaf `mmap` (optional `feature = "mmap"`)**: Pin immutable leaves into an 8-byte-aligned read-only `SlabPin` (`PROT_READ`) for zero-copy `&[u8]` / `&[f64]` / `&[u64]` slices and zero-copy `FrozenLeaf::as_buffa_view<'a, M: buffa::MessageView<'a>>()`.

## Merkle Encoding (4-Tuple Layout)

`protoarc` computes an algorithm-tagged (`HashAlgorithm::Sha256`) **structural tree hash** (`TreeHash`) over each `ProtoNode`. `TreeHash` hashes the decoded structural tree — **never** raw protobuf wire bytes.

### 1. `ProtoNode` Hash (4-Part Domain-Separated Layout)
Every `ProtoNode` hashes the following 4-part sequence:

```text
TreeHash(ProtoNode) = Sha256(
  1. domain_tag     : b"protoarc:v1:message",
  2. field_count    : u64_le(fields.len()),
  3. sorted_fields  : for (field_number: u32_le, kind_tag: u8, payload) in fields (ascending field_number),
  4. unknown_section: if !unknown.is_empty() {
                        (b"protoarc:v1:unknown", u64_le(unknown.len()),
                         [(field_number: u32_le, wire_type: u8, u64_le(len), raw_bytes), ...])
                      }
)
```

- **Sub-message sharing**: a `FieldValue::Message` contributes `(kind_tag = 0x04, algorithm_tag: u8, child_hash[32])`, so `NodeRef::Hot(Arc<ProtoNode>)` and `NodeRef::Cold(TreeHash)` produce the **exact same parent `TreeHash`**.
- **Kind tags**: `0x01` Scalar, `0x02` Bytes / `FrozenBytes`, `0x03` String, `0x04` MessageRef, `0x05` Repeated, `0x06` Map (canonical sorted `MapKey` order).

### 2. `FieldProof` Step (4-Tuple Witness)
Each level of a Merkle inclusion proof (`ProofStep` in `src/proof.rs`) is a 4-tuple reconstructing one `ProtoNode` bottom-up from the proven leaf to the root `TreeHash`:

```text
ProofStep = (
  step                : PathStep,                   // (field_number, optional Index | MapKey)
  sibling_fields      : BTreeMap<u32, FieldValue>,  // sibling fields (child messages collapsed to Cold)
  collection_siblings : CollectionSiblings,         // Repeated { prefix, suffix } | Map { entries } | None
  unknown             : Vec<UnknownField>,          // preserved unknown fields of this node
)
```

### 3. Wide Collections (4-Ary Merkle Buckets)
For wide collections (e.g. 256+ elements), `build_4ary_merkle_tree(leaves)` groups leaf `ProtoNode`s into balanced 4-ary internal `ProtoNode` buckets (field numbers `1..=4` holding up to 4 child `NodeRef`s), addressed via `merkle_4ary_path(total_leaves, index, leaf_tail)`. This gives `O(log_4 N)` copy-on-write `fork` node allocation and `O(log_4 N)` `FieldProof` size instead of rehashing a flat collection.

## Decode Safety & Trusted vs. Untrusted Modes

Block decoding (`decode_node_block_with`, `ProtoArc::from_cold_with`, `ProtoArc::hydrate_path_with`) is configured via `DecodeOptions`:

- **Length-vs-buffer bounds are always enforced** in every mode so malformed counts can never trigger an out-of-bounds allocation panic.
- **`max_depth: Option<usize>`** (default `Some(DEFAULT_MAX_DECODE_DEPTH)` = `Some(64)`): configurable cap on nested collection/value recursion (`DecodeOptions::with_max_depth(Some(n))` or `None`).
- **`DecodeOptions::untrusted()`** *(default)*: `max_depth = Some(64)`, `verify_hash = true` (verifies decoded node `TreeHash` against the requested block hash on every `BlockStore` load).
- **`DecodeOptions::trusted()`**: `max_depth = Some(64)`, `verify_hash = false` (skips block-hash verification on trusted local stores while keeping length-vs-buffer validation active, enabling direct measurement of trusted vs. untrusted hydration cost).

## Implemented vs. Planned

| Feature | Status |
|---|---|
| `ProtoArc`, `ProtoNode`, `fork`, `FieldPath`/`FieldMask`, `project` | Implemented |
| Algorithm-tagged `TreeHash` (`HashAlgorithm::Sha256`) & explicit presence | Implemented |
| Always-on `buffa` + `buffa-reflect` descriptor-guided `ProtoArc::from_wire` | Implemented |
| Native 4-ary Merkle collections (`build_4ary_merkle_tree`, `merkle_4ary_path`) | Implemented |
| `BlockStore` (`MemStore`), `dehydrate` / `from_cold` / `hydrate_path` | Implemented |
| Merkle `FieldProof` + `verify_proof` | Implemented |
| Optional `feature = "mmap"` 8-byte-aligned `SlabPin` / `FrozenLeaf` + `as_buffa_view` | Implemented |
| `no_std + alloc` verifier build | Planned |

## Non-goals

- **No network or async I/O inside field getters.** `ProtoArc` reads are synchronous over local memory or a local `BlockStore`.
- **No cross-object orchestration or in-place mutation.** `ProtoArc` values are immutable; change propagation belongs to the caller/manifold.
- **No replacement for an ordered Posit log.** `ProtoArc` is a materialized state value at a cut, not a journal.

## Documentation

- [`SPEC.md`](SPEC.md) — Target design, data model, tree-hash rules, `buffa` interop, and frozen-leaf `mmap` notes.
- [`paper/protoarc.md`](paper/protoarc.md) / [`paper/protoarc.pdf`](paper/protoarc.pdf) — 2-page technical paper describing the data model, 4-tuple Merkle encoding, `buffa` interop, and preliminary evaluation.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
