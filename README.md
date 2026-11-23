# protoarc

> **Status: v0.0 prototype** — standalone immutable copy-on-write field tree with Merkle inclusion proofs and optional read-only `mmap` slabs. Not yet wired to `buffa` descriptor decoding (planned as an always-on dependency next, alongside chunked Merkle `Repeated`/`Map` collections, explicit default-value preservation, and `Digest` → `TreeHash` renaming).

`protoarc` provides an `Arc`-like persistent value abstraction (`ProtoArc`) for structured protobuf-shaped trees:

- **`O(1)` clone & fork**: Forking an earlier tree shares untouched sub-messages by `Arc` pointer in memory and by 32-byte structural hash on disk (`BlockStore`).
- **Granular copy-on-write (`fork(prior, diff)`)**: Applying a `FieldDiff` clones only the `O(depth)` spine along edited `FieldPath`s; untouched siblings keep their exact `Arc` pointers.
- **`O(1)` subtree equality**: Two trees compare subtrees by `Arc::ptr_eq` (hot) or 32-byte structural hash (cold / dehydrated).
- **`FieldPath` & `FieldMask` projection**: Numbered paths (`field_number` + optional repeated `Index` or typed `MapKey`, matching `buf.validate.FieldPath`) support `O(|diff|)` mask intersection and `project(mask)` (collapsing untouched child messages to `NodeRef::Cold`).
- **Frozen-leaf `mmap` (optional `feature = "mmap"`)**: Pin immutable leaves into an 8-byte-aligned read-only `SlabPin` (`PROT_READ`) for zero-copy `&[u8]` / `&[f64]` / `&[u64]` slices.

## Merkle Encoding (4-Tuple Layout)

`protoarc` computes a domain-separated SHA-256 **structural tree hash** over each `ProtoNode` (note: this hashes the decoded `ProtoNode` tree, **not** raw protobuf wire bytes; until descriptor-guided `buffa` decoding is wired in, two raw wire encodings with reordered unknown fields hash differently).

### 1. `ProtoNode` Hash (4-Part Domain-Separated Layout)
Every `ProtoNode` hashes the following 4-part sequence:

```text
Hash(ProtoNode) = SHA256(
  1. domain_tag     : b"protoarc:v1:message",
  2. field_count    : u64_le(fields.len()),
  3. sorted_fields  : for (field_number: u32_le, kind_tag: u8, payload) in fields (ascending field_number),
  4. unknown_section: if !unknown.is_empty() {
                        (b"protoarc:v1:unknown", u64_le(unknown.len()),
                         [(field_number: u32_le, wire_type: u8, u64_le(len), raw_bytes), ...])
                      }
)
```

- **Sub-message sharing**: a `FieldValue::Message` contributes `(kind_tag = 0x04, child_hash[32])`, so `NodeRef::Hot(Arc<ProtoNode>)` and `NodeRef::Cold(hash)` produce the **exact same parent hash**.
- **Kind tags**: `0x01` Scalar, `0x02` Bytes / `FrozenBytes`, `0x03` String, `0x04` MessageRef, `0x05` Repeated, `0x06` Map (canonical sorted `MapKey` order).

### 2. `FieldProof` Step (4-Tuple Witness)
Each level of a Merkle inclusion proof (`ProofStep` in `src/proof.rs`) is a 4-tuple reconstructing one `ProtoNode` bottom-up from the proven leaf to the root hash:

```text
ProofStep = (
  step                : PathStep,                   // (field_number, optional Index | MapKey)
  sibling_fields      : BTreeMap<u32, FieldValue>,  // sibling fields (child messages collapsed to Cold)
  collection_siblings : CollectionSiblings,         // Repeated { prefix, suffix } | Map { entries } | None
  unknown             : Vec<UnknownField>,          // preserved unknown fields of this node
)
```

### 3. Wide Collections (4-Ary Merkle Buckets)
For wide collections (e.g. 500+ elements), grouping leaves into 4-ary internal `ProtoNode` buckets (field numbers `1..=4` holding 4 child `NodeRef`s) gives `O(log_4 N)` copy-on-write rehash and proof size instead of rehashing a flat collection. Native chunked Merkle `Repeated` / `Map` support is planned directly inside `protoarc`.

## Decode Safety & Trusted vs. Untrusted Modes

Block decoding (`decode_node_block_with`, `ProtoArc::from_cold_with`, `ProtoArc::hydrate_path_with`) is configured via `DecodeOptions`:

- **Length-vs-buffer bounds are always enforced** in every mode so malformed counts can never trigger an out-of-bounds allocation panic.
- **`max_depth: Option<usize>`** (default `Some(DEFAULT_MAX_DECODE_DEPTH)` = `Some(64)`): configurable cap on nested collection/value recursion (`DecodeOptions::with_max_depth(Some(n))` or `None`).
- **`DecodeOptions::untrusted()`** *(default)*: `max_depth = Some(64)`, `verify_digest = true` (verifies decoded node hash against the requested block hash on every `BlockStore` load).
- **`DecodeOptions::trusted()`**: `max_depth = Some(64)`, `verify_digest = false` (skips block-hash verification on trusted local stores while keeping length-vs-buffer validation active, enabling direct measurement of trusted vs. untrusted hydration cost).

## Implemented vs. Planned

| Feature | Status |
|---|---|
| `ProtoArc`, `ProtoNode`, `fork`, `FieldPath`/`FieldMask`, `project` | Implemented |
| `BlockStore` (`MemStore`), `dehydrate` / `from_cold` / `hydrate_path` | Implemented |
| Merkle `FieldProof` + `verify_proof` | Implemented |
| Optional `feature = "mmap"` 8-byte-aligned `SlabPin` / `FrozenLeaf` | Implemented |
| Always-on `buffa` + `buffa-reflect` descriptor-guided `from_wire` & `MessageView<'a>` | Planned |
| Native chunked Merkle `Repeated` / `Map` trees | Planned |
| Explicit default-value preservation + algorithm-tagged `TreeHash` rename | Planned |
| `no_std + alloc` verifier build | Planned |

## Non-goals

- **No network or async I/O inside field getters.** `ProtoArc` reads are synchronous over local memory or a local `BlockStore`.
- **No cross-object orchestration or in-place mutation.** `ProtoArc` values are immutable; change propagation belongs to the caller/manifold.
- **No replacement for an ordered Posit log.** `ProtoArc` is a materialized state value at a cut, not a journal.

## Documentation

- [`SPEC.md`](SPEC.md) — Target design, data model, tree-hash rules, `buffa` interop plan, and frozen-leaf `mmap` notes.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
