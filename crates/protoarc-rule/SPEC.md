# `protoarc-rule` Specification (commitment format v3)

Status: **v3, unreleased** (`#![no_std]` core rule crate over `sha2` and `blake3`; MSRV `1.88`).
Format v3 is released once, as protoarc `0.2.0`, after core/E5.3.1; until then the crate is
`0.2.0-pre.1` and the format may still change. core/E5.1.1 added the redaction modes `NONE` and
`PLAIN_HASH` (§4.4) and BLAKE3; core/E5.3.1 adds `SALTED_HASH`.

---

## 1. Scope and Design Rulings

`protoarc-rule` defines the normative structural tree-hash rules, compact unified node-body / stored-block format, and `#![no_std]` proof and update-witness verifiers for ProtoArc commitment format v3 (`quneiform/protoarc#3`, `quneiform/qune#189`, core/E5.0.2).

### Ruled Items
1. **Exact-bit floats**: `Float` (`f32`) and `Double` (`f64`) scalars are hashed by exact IEEE-754 bits (`to_bits()`). Neither `-0.0` nor NaN payloads are folded.
2. **Literal domain tags in hasher input only**: Domain-separation tags are fed literally into the hasher and never written into stored blocks or onto the protobuf wire.
3. **Compact unified body**: Under mode `NONE` the stored block body equals the hash input body (mode `PLAIN_HASH` hashes the body's digest form instead, §4.4):
   - `NodeKind::Message`: `hash_input = b"protoarc:v3:message" || body`, `stored_block = b"PA3M" || body`
   - `NodeKind::Bucket`: `hash_input = b"protoarc:v3:bucket" || body`, `stored_block = b"PA3B" || body`
4. **Large `bytes` (and `string`) chunk trees**: Values exceeding `inline_bytes_threshold` enter the parent node by their 32-byte chunk-tree root digest, computed with distinct leaf, internal-node, and length-committed outer-root domain tags.
5. **Multi-algorithm roots**: The rule is parameterized over `RuleHasher` / `HasherAlg` and `AlgorithmId`. Within a single root calculation, every nested child `Message`, `BytesTree`, `StringTree`, and `Collection` digest is computed under that same algorithm. One cut may carry multiple roots across algorithms. Two algorithms are named: SHA-256 (`AlgorithmId` 1, `Sha256Hasher` / `Sha256Alg`) and BLAKE3 (`AlgorithmId` 2, `Blake3Hasher` / `Blake3Alg`, 32-byte output; the id is proposed on `quneiform/protoarc#3`, core/E5.F9).
6. **List collections** (format v3, §4.3): a repeated field with more than `COLLECTION_THRESHOLD` elements is committed as a 4-ary Merkle collection with its length; at or below the threshold it stays inline. The threshold and the chunk size are format constants, written into the list domain tags.
7. **Every block kind has a v3 magic** (§3.3). A v3 reader refuses the five format v2 magics (`PAB3`, `PABB`, `PABL`, `PABN`, `PABR`) with `RuleError::UnsupportedFormatVersion { version: 2 }`, naming the version.
8. **Redaction modes** (§4.4, core/E5.1.1): `RedactionMode::None` and `RedactionMode::PlainHash`, chosen when a tree is created and part of its root format. Every hashing and encoding entry point takes the mode; a node's domain tag and block magic name it, so a node verified under the other mode fails (`RuleError::RedactionModeMismatch` from the magic, or a digest mismatch if the magic is rewritten). Mode `NONE` is the format of §3 and §4.3 unchanged. Mode `PLAIN_HASH` commits every field entry, inline list element, list collection chunk and map entry through its own digest, so each can be replaced by a stub without changing the root; it needs the `alloc` feature (`RuleError::PlainHashNeedsAlloc` without it).

### Explicitly Open / Unsettled Items (Not Frozen in Code)
1. **Chunk-tree constants** (`inline_bytes_threshold`, `chunk_size`, `arity`): `ChunkTreeConfig` has **no** `Default` implementation in `protoarc-rule`; all three parameters are caller-supplied.
2. **Keyed map structure**: The internal radix-bucket representation of `MerkleMap` and `KeyedMap*` proofs is encapsulated and provisional.
3. **Naming of hash algorithms**: `HashAlgorithm` (`#[non_exhaustive]`) names `Sha256 = 1` and `Blake3 = 2`. BLAKE3's id is a proposal on `quneiform/protoarc#3` (core/E5.F9) until that issue records it; the vectors of §5 use it. Any other algorithm is an opaque non-zero `AlgorithmId(u8)` (tests use 255 for a stand-in).
4. **Wire layout of proofs and witnesses**: Proofs and update witnesses are defined as Rust structs only; no binary/protobuf wire layout is frozen.

---

## 2. Domain-Separation Tags

All domain tags are literal ASCII byte slices fed into the hasher only:

| Constant | Literal Bytes | Length | Purpose |
|---|---|---|---|
| `TAG_MESSAGE` | `b"protoarc:v3:message"` | 19 B | Message node hash prefix |
| `TAG_BUCKET` | `b"protoarc:v3:bucket"` | 18 B | Internal Merkle bucket node hash prefix |
| `TAG_LIST_ROOT` | `b"protoarc:v3:list:t16:c16"` | 24 B | List collection root (leaf kind, length, inner root); names the threshold and chunk size |
| `TAG_LIST_NODE` | `b"protoarc:v3:list:node"` | 21 B | List collection internal node |
| `TAG_LIST_CHUNK` | `b"protoarc:v3:list:chunk:c16"` | 26 B | List collection chunk leaf; names the chunk size |
| `TAG_COLLECTION` | `b"protoarc:v3:collection"` | 22 B | Length-committed root of the bucket-node structures (`MerkleCollection`, `MerkleMap`) |
| `TAG_BYTES_ROOT` | `b"protoarc:v3:bytes"` | 17 B | Inline bytes leaf or chunk-tree outer root |
| `TAG_BYTES_CHUNK_LEAF` | `b"protoarc:v3:bytes:leaf"` | 22 B | Bytes chunk leaf |
| `TAG_BYTES_CHUNK_NODE` | `b"protoarc:v3:bytes:node"` | 22 B | Bytes chunk internal node |
| `TAG_STRING_ROOT` | `b"protoarc:v3:string"` | 18 B | Inline string leaf or chunk-tree outer root |
| `TAG_STRING_CHUNK_LEAF` | `b"protoarc:v3:string:leaf"` | 23 B | String chunk leaf |
| `TAG_STRING_CHUNK_NODE` | `b"protoarc:v3:string:node"` | 23 B | String chunk internal node |
| `TAG_UNKNOWN_SECTION` | `b"protoarc:v3:unknown"` | 19 B | Reserved unknown-field section tag |
| `TAG_PH_MESSAGE` | `b"protoarc:v3:ph:message"` | 22 B | Mode `PLAIN_HASH` message node, over its digest form (§4.4) |
| `TAG_PH_BUCKET` | `b"protoarc:v3:ph:bucket"` | 21 B | Mode `PLAIN_HASH` bucket node |
| `TAG_PH_VALUE` | `b"protoarc:v3:ph:value"` | 20 B | Mode `PLAIN_HASH` value digest (field entry value, list element, map value, inline list, map) |
| `TAG_PH_MAP_ENTRY` | `b"protoarc:v3:ph:map:entry"` | 24 B | Mode `PLAIN_HASH` map entry digest |
| `TAG_PH_LIST_ROOT` | `b"protoarc:v3:ph:list:t16:c16"` | 27 B | Mode `PLAIN_HASH` list collection root |
| `TAG_PH_LIST_NODE` | `b"protoarc:v3:ph:list:node"` | 24 B | Mode `PLAIN_HASH` list collection node |
| `TAG_PH_LIST_CHUNK` | `b"protoarc:v3:ph:list:chunk:c16"` | 29 B | Mode `PLAIN_HASH` list collection chunk leaf, over its elements' kinds and digests |
| `TAG_PH_HIDDEN_CHUNK` | `b"protoarc:v3:ph:list:hidden"` | 26 B | Store key of a mode `PLAIN_HASH` hidden chunk marker (§4.4); no digest uses it |
| (keyed map radix) | `b"protoarc:v3:mapkey"` | 18 B | Provisional `MerkleMap` key radix |

---

## 3. Compact Unified Body Grammar

All varints (`varint(...)`) are **canonical minimal unsigned LEB128**. Decoders reject non-minimal varints (such as `[0x81, 0x00]` for `1`) and overflows.

```text
body    := c:varint(u64) field{c} u:varint(u64) unknown{u}
field   := n:varint(u32 >= 1) value             // strictly ascending n
value   := k:u8 payload
unknown := n:varint(u32 >= 1) wt:u8 l:varint(u64) raw_bytes[l]
```

Where `wt` is `WireType as u8` (`0 = Varint`, `1 = Fixed64`, `2 = LengthDelimited`, `5 = Fixed32`; all others rejected), and `raw_bytes` matches `wt` (`Varint`: valid 1..=10B protobuf varint; `Fixed32`: 4B; `Fixed64`: 8B; `LengthDelimited`: `l` bytes).

### 3.1 1-Byte Kind Tag `k` (`FieldKindTag`)

| `k` | Variant | Payload | Notes |
|---|---|---|---|
| `0x01` | `Bool` | `u8` (`0x00` or `0x01`) | Rejects `>= 2` |
| `0x02` | `Int32` | `4B LE` | `i32::to_le_bytes()` |
| `0x03` | `Int64` | `8B LE` | `i64::to_le_bytes()` |
| `0x04` | `Uint32` | `4B LE` | `u32::to_le_bytes()` |
| `0x05` | `Uint64` | `8B LE` | `u64::to_le_bytes()` |
| `0x06` | `Float` | `4B LE` | `f32::to_bits().to_le_bytes()` (exact bits) |
| `0x07` | `Double` | `8B LE` | `f64::to_bits().to_le_bytes()` (exact bits) |
| `0x08` | `Enum` | `4B LE` | `i32::to_le_bytes()` |
| `0x09` | `BytesInline` | `l:varint(u64) || bytes[l]` | Used when `l <= inline_bytes_threshold` |
| `0x0A` | `BytesTree` | `digest[32]` | Chunk-tree root (when `l > inline_bytes_threshold` or collapsed) |
| `0x0B` | `StringInline` | `l:varint(u64) || utf8[l]` | Used when `l <= inline_bytes_threshold`; valid UTF-8 checked |
| `0x0C` | `StringTree` | `digest[32]` | String chunk-tree root (when `l > inline_bytes_threshold` or collapsed) |
| `0x0D` | `Message` | `digest[32]` | Child node root under the active algorithm |
| `0x0E` | `Repeated` | `count:varint(u64) || value{count}` | Only for `count <= COLLECTION_THRESHOLD`, a larger `count` rejected (`InvalidCollectionShape`); nested `0x0E`/`0x0F`/`0x10` rejected |
| `0x0F` | `Map` | `count:varint(u64) || (map_key value){count}` | Uniform strictly ascending `map_key`; nested `0x0E`/`0x0F`/`0x10` rejected |
| `0x10` | `Collection` | `len:varint(u64) || list_root[32]` | A list with `len > COLLECTION_THRESHOLD` (§4.3); rejected at or below the threshold and when nested |
| `0x11` | `Stub` | `k:u8 || digest[32]` | Mode `PLAIN_HASH` only (refused under `NONE` with `RuleError::StubRefused`): a hidden value of kind `k` with its value digest (§4.4). `k` is never `0x11` and never a digest kind (`0x0A`, `0x0C`, `0x0D`), whose stub is written as that kind; inside a list or map `k` is never `0x0E`/`0x0F`/`0x10` |

### 3.2 `map_key` Encoding (`MapKeyTag`)

| Tag | Variant | Payload | Ordering |
|---|---|---|---|
| `0x01` | `Bool` | `u8` (`0x00` or `0x01`) | `false < true` |
| `0x02` | `Int` | `8B LE` (`i64::to_le_bytes()`) | Signed numeric ascending |
| `0x03` | `Uint` | `8B LE` (`u64::to_le_bytes()`) | Unsigned numeric ascending |
| `0x04` | `String` | `l:varint(u64) || utf8[l]` | Bytewise UTF-8 lexicographical |

Both `hash_node` (via `BodyEncoder`) and `decode_node_body` reject `field_number == 0`, duplicate or descending field numbers, duplicate or descending map keys, heterogeneous map key types, nested collections, invalid UTF-8, invalid bool bytes, and non-minimal varints.

### 3.3 Stored Block Kinds (`BlockKind`)

Every stored block is `magic[4] || bytes`; for node, list and chunk blocks the bytes after the magic are exactly what is hashed after the block's domain tag (byte chunk blocks take the `bytes` or `string` tags by context).

| Magic | Block kind | Bytes after the magic | Hash |
|---|---|---|---|
| `PA3M` | Message node | `body` | `H(TAG_MESSAGE || body)` |
| `PA3B` | Bucket node | `body` | `H(TAG_BUCKET || body)` |
| `PA3C` | List collection root | `leaf_kind:u8 || varint(len) || inner_root[32]` | `H(TAG_LIST_ROOT || ...)` |
| `PA3N` | List collection node | `varint(k) || child[32]{k}`, `1 <= k <= 4` | `H(TAG_LIST_NODE || ...)` |
| `PA3S` | List collection chunk leaf | `varint(n) || value{n}`, `1 <= n <= COLLECTION_CHUNK_SIZE` | `H(TAG_LIST_CHUNK || ...)` |
| `PA3L` | Byte chunk leaf | `varint(l) || bytes[l]` | `H(TAG_BYTES_CHUNK_LEAF || ...)` / string |
| `PA3I` | Byte chunk node | `varint(k) || child[32]{k}` | `H(TAG_BYTES_CHUNK_NODE || ...)` / string |
| `PA3R` | Byte chunk root | `varint(total_len) || inner_root[32]` | `H(TAG_BYTES_ROOT || ...)` / string |
| `PH3M` | Mode `PLAIN_HASH` message node | `body` (stubs allowed) | `H(TAG_PH_MESSAGE || digest form of body)` (§4.4) |
| `PH3B` | Mode `PLAIN_HASH` bucket node | `body` (stubs allowed) | `H(TAG_PH_BUCKET || digest form of body)` |
| `PH3C` | Mode `PLAIN_HASH` list collection root | as `PA3C` | `H(TAG_PH_LIST_ROOT || ...)` |
| `PH3N` | Mode `PLAIN_HASH` list collection node | as `PA3N` | `H(TAG_PH_LIST_NODE || ...)` |
| `PH3S` | Mode `PLAIN_HASH` list collection chunk leaf | as `PA3S`, values may be stubs | `H(TAG_PH_LIST_CHUNK || varint(n) || (k || value_digest){n})` |
| `PH3H` | Mode `PLAIN_HASH` hidden chunk marker | `chunk_digest[32]` | stored under `H(TAG_PH_HIDDEN_CHUNK || chunk_digest)`; not part of any digest (§4.4) |

The byte chunk blocks (`PA3L`, `PA3I`, `PA3R`) belong to no mode: a large value's chunk tree is the same in both. A mode `PLAIN_HASH` node or chunk block is no longer `magic || hashed bytes`: its stored body holds the values (or their stubs), and verification builds the digest form from it (§4.4). `verify_stored_block` takes the mode it expects and refuses a block whose magic names the other.

The format v2 magics `PAB3` (v2 message, despite its name), `PABB`, `PABL`, `PABN` and `PABR` are refused with `RuleError::UnsupportedFormatVersion { version: 2 }` by `BlockKind::from_magic`, the node block decoder, `verify_stored_block` and every store reader in `protoarc-tree`. Only the v2 → v3 migration reads format v2 (`protoarc_tree::migrate_v2_to_v3`, core/E5.1.2): its tags, magics and block readers are private to `protoarc-tree`'s `migrate` module, and the one item it takes from this crate, `decode_node_body_lists_unbounded`, is the body grammar without format v3's bound on inline lists; it verifies no digest and reads no magic.

---

## 4. Chunk-Tree Hashing & Collection Root

### 4.1 Standalone Leaf / Chunk Tree (`ChunkTreeConfig { inline_bytes_threshold, chunk_size, arity }`)
- If `bytes.len() <= inline_bytes_threshold` (standalone leaf digest):
  `H(TAG_BYTES_ROOT || varint(bytes.len()) || bytes)` (or `TAG_STRING_ROOT` for string).
- If `bytes.len() > inline_bytes_threshold` (chunk tree):
  1. Partition `bytes` into contiguous chunks of `chunk_size` bytes (`chunks(chunk_size)`).
  2. Leaf digest per chunk: `d_i = H(TAG_BYTES_CHUNK_LEAF || varint(chunk_i.len()) || chunk_i)` (or `TAG_STRING_CHUNK_LEAF`).
  3. While `level.len() > 1`: group `level` into `chunks(arity)` and reduce each group `g` via
     `H(TAG_BYTES_CHUNK_NODE || varint(g.len()) || d_0 || ... || d_{m-1})` (or `TAG_STRING_CHUNK_NODE`).
  4. Commit total length at outer root:
     `H(TAG_BYTES_ROOT || varint(bytes.len()) || inner_root)` (or `TAG_STRING_ROOT`).

### 4.2 Bucket Collection Root (`MerkleCollection`, `MerkleMap`)
- `len == 0`: `H(b"protoarc:v3:collection" || varint(0))`
- `len > 0`: `H(b"protoarc:v3:collection" || varint(len) || inner_root[32])`

The standalone `MerkleCollection` and the provisional `MerkleMap` keep their bucket-node structure under this root. List fields use §4.3. Both stay mode `NONE` (core/E5.1.1 did not change them; see the open question below), and they refuse content of another mode rather than building it: `MerkleCollection::from_leaves` and `build_4ary_merkle_tree` refuse a leaf whose mode is not `NONE` with `ArcError::RedactionModeMismatch`, and `MerkleMap::from_entries`, `insert` and `fork_batch` refuse a value holding a hot message of another mode (`RedactionModeMismatch`) or a stub `NONE` cannot commit (`StubRefused`). Building their buckets in the leaves' mode was the other choice; it was not taken because the bucket proofs (`verify_collection_proof`, the keyed-map proofs) are mode `NONE` only, and whether these structures move onto §4.3 is the open question below.

So format v3 has two 4-ary length-committed collection commitments: this bucket-node root and the list rule of §4.3. The plan for core/E5.0.2 said list fields would use `MerkleCollection` generalized; they use a new rule instead, and `MerkleCollection` was not moved onto it. Whether to move it (message leaves by digest, the §4.3 tags and blocks) or keep both is open, and is to be recorded as an owner decision before core/E5.1.1 builds on this format. Nothing in hashing, the store, proofs, the wire codec, C or CEL uses the standalone `MerkleCollection` today.

### 4.3 List Collections

Format constants: `COLLECTION_THRESHOLD` = 16, `COLLECTION_CHUNK_SIZE` = 16, `COLLECTION_ARITY` = 4.

A repeated field with `len <= COLLECTION_THRESHOLD` elements is encoded inline (`0x0E`). With `len > COLLECTION_THRESHOLD` its parent body holds `0x10 || varint(len) || list_root[32]`, where:

1. **Leaves.** If the elements are messages, each element's message digest is one leaf (`leaf_kind = 1`), unwrapped. Otherwise (scalars, `bytes`, `string`; `leaf_kind = 2`) consecutive elements are packed into chunk leaves of `COLLECTION_CHUNK_SIZE` elements, the last chunk holding the rest: chunk `j` holds elements `16j .. min(16j + 16, len)` and its leaf is `H(TAG_LIST_CHUNK || varint(n) || value{n})`, each `value` encoded exactly as an inline repeated element (§3.1; a `bytes`/`string` element above `inline_bytes_threshold` enters by its chunk-tree digest, tag `0x0A`/`0x0C`). A list mixing message and non-message elements has no collection form and is refused (`RuleError::MixedCollection`); at or below the threshold it stays inline as in v2.
2. **Nodes.** The leaves are grouped four at a time, level by level, the last group of a level holding what is left; each group becomes `H(TAG_LIST_NODE || varint(k) || child_0 || ... || child_{k-1})`. A level of one digest is the inner root (a single leaf is its own inner root).
3. **Root.** `list_root = H(TAG_LIST_ROOT || leaf_kind:u8 || varint(len) || inner_root)`.

So the shape is fixed by `len` and `leaf_kind`: `leaves = len` (messages) or `ceil(len / 16)` (values), and `height = ceil(log4(leaves))` node levels. An element inclusion proof (`CollectionSiblings::Collection`) carries, per node level, the other digests of its group (at most three), so at most `3 × height` sibling digests, plus for a value chunk the other elements of that chunk; message elements carry no other element's value. A reader using another threshold or chunk size computes other tags, so it fails verification rather than computing a plausible root. `RepeatedView::collection_digest` lets a view hand over an already computed `list_root`, as `visit_bytes_digest` does for a chunked value.

### 4.4 Redaction mode `PLAIN_HASH` (core/E5.1.1)

The stored body of a `PLAIN_HASH` node is the §3 body, in which any value may be a stub (`0x11 || k || digest`). The node's digest is taken over the body's **digest form**, in which every field entry is fixed-size:

```text
node        = H(TAG_PH_MESSAGE || varint(c) || (varint(n) || k || v){c} || unknown_section)
v           = value digest of the entry's value (k its kind; a stub's k and digest as given)
```

The unknown section is copied as stored: it has no digest form and no stub. Under `PLAIN_HASH` it therefore stays plaintext in every stored block and in every proof step at its node's level (`ProofStep::unknown`), whatever else is stubbed. Unknown fields come from `ExactScheme` wire input or from a caller passing them to `ProtoNode::new`, so a caller hiding data must not carry it in unknown fields. Giving the section a digest form is a format change, not made in core/E5.1.1.

The value digest `v` of one value (a field entry's value, a list element, a map value):

| Value | `v` |
|---|---|
| `0x0A` `BytesTree`, `0x0C` `StringTree`, `0x0D` `Message` | the payload digest itself (a chunk-tree root or message digest), unwrapped |
| `0x0E` inline list of `n` elements | `H(TAG_PH_VALUE || 0x0E || varint(n) || k_0 || e_0 || ... || k_{n-1} || e_{n-1})`, `k_i` and `e_i` each element's kind and value digest |
| `0x0F` map of `n` entries | `H(TAG_PH_VALUE || 0x0F || varint(n) || m_0 || ... )`, `m_j = H(TAG_PH_MAP_ENTRY || map_key_j || k_j || v_j)` (`k_j` the value's kind), keys strictly ascending; a body with keys out of order or repeated has no digest |
| `0x11` stub | its digest (its kind is `k`) |
| any other (scalars, inline `bytes`/`string`, `0x10` `Collection`) | `H(TAG_PH_VALUE || k || payload)`, the value's stored bytes |

List collections (§4.3) under `PLAIN_HASH` keep their shape with the `TAG_PH_LIST_*` tags. A message leaf is the element's message digest; a value chunk leaf is `H(TAG_PH_LIST_CHUNK || varint(n) || k_0 || e_0 || ... || k_{n-1} || e_{n-1})` over its elements' kinds and value digests, so one element can be a stub inside its chunk, and a wholly hidden chunk is one digest (a *chunk stub*, `ValueVisitor::visit_chunk_stub`) with no chunk block stored. In its place the store holds a *hidden chunk marker* (`PH3H || chunk_digest`, §3.3) under the key `H(TAG_PH_HIDDEN_CHUNK || chunk_digest)`, so a reader can tell a hidden chunk (it rebuilds the chunk's positions as the chunk stub) from a lost block (`MissingBlock`). The marker holds only the digest the list node already commits; it is a store entry, not part of any digest. A stored stub (in a block, or a hidden chunk's marker) carries only the digest under the algorithm its block is stored under, so a tree holding stubs, read back from a store, has no root under another algorithm: the hidden values are not there to hash again, and a digest the store supplied for them would not be checked by anything (a `StoreBackedTree` asked for such a root returns an error).

Every place a value's digest enters a parent's digest form commits its kind beside it (a field entry's `k`, an element's `k_i`, a map value's `k_j`), so a stub cannot be relabelled with another kind, and neither can a `0x0A`/`0x0C`/`0x0D` value whose `v` is its bare payload digest.

So a stub of a field entry holds its field number (in the body), kind and value digest, and nothing else; the same stub form stands for a scalar, an inline value, an inline list or map, a collection, a large `bytes`/`string` value (by its chunk-tree root) and a message. A map entry stub at this level keeps its key (`map_key || 0x11 || k || v`); proofs carry other entries by `m_j` alone (`CollectionSiblings::MapEntries`). Such a proof shows that the entry is in the committed map, not that its key appears in it once: the verifier sees no other key, so it cannot check their order. The hasher refuses a map body whose keys are not strictly ascending, so a root built by protoarc has unique keys, but a root hashed by hand is not checked; a verifier who did not build the root takes key uniqueness on trust from whoever did. Mode `NONE` map proofs (`CollectionSiblings::Map`) carry every key and are checked for order. The rule refuses stubs under `NONE` except where the body already holds a digest (`0x0A`, `0x0C`, `0x0D`, written as that kind).

**Cost against `NONE`** (`E5.A5` (g); `qm unit protoarc protoarc-tree test --target redaction_modes --filter redaction_mode_cost --ignored`, debug build, SHA-256, Apple silicon, 28 Nov 2026; hash time is the median over fresh builds, stored bytes are every block of one dehydration):

| Value | `NONE` hash µs | `PLAIN_HASH` hash µs | ratio | `NONE` stored B (blocks) | `PLAIN_HASH` stored B (blocks) |
|---|---|---|---|---|---|
| Reference message, 301 fields (scalars, strings, child messages, small lists, a map) | 660 | 1,516 | 2.3 | 7,428 (51) | 7,428 (51) |
| 10,000-element `int64` list | 3,097 | 25,322 | 8.2 | 120,981 (838) | 120,981 (838) |
| 10,000-element message list | 38,161 | 116,436 | 3.1 | 732,371 (13,338) | 732,371 (13,338) |

Stored bytes are the same: a `PLAIN_HASH` block stores the same body under another magic, and only a stub changes it (34 bytes in place of the value, plus the field number; a hidden chunk stores a 36-byte marker in place of its block). The hash cost is one extra hash per entry, element and map entry, plus building the digest form from the buffered body; it is largest for long scalar lists, where `NONE` hashes a chunk of 16 values in one call and `PLAIN_HASH` hashes each value. A second root on a `StoreBackedTree` (a root under an algorithm other than the stored one) hydrates the whole tree: 51 block reads and 4,078 µs for the reference message, 838 block reads and 54,250 µs for the `int64` list, against no reads for the stored algorithm's root.

**Threshold measurement** (`E5.A3` (f); `qm unit protoarc protoarc-tree test --target collections --filter collection_threshold_measure --ignored`, debug build, SHA-256, Apple silicon, 27 Nov 2026). Hash time is the list's share of hashing its parent with the element digests already cached; proof size is the worst-case bytes an element proof carries for the list (inline: every other element; collection: sibling digests plus chunk neighbours).

| Elements | Message: inline µs / proof B | Message: collection µs / proof B | `int64`: inline µs / proof B | `int64` collection, chunk 8: µs / proof B | chunk 16: µs / proof B | chunk 32: µs / proof B |
|---|---|---|---|---|---|---|
| 4 | 3.8 / 99 | 9.1 / 96 | 2.7 / 27 | 7.9 / 27 | 9.9 / 27 | 17.4 / 27 |
| 8 | 4.5 / 231 | 15.0 / 128 | 3.7 / 63 | 12.4 / 63 | 8.3 / 63 | 8.5 / 63 |
| 16 | 6.8 / 495 | 22.7 / 192 | 4.3 / 135 | 14.0 / 95 | 9.8 / 135 | 9.7 / 135 |
| 32 | 11.3 / 1,023 | 42.3 / 224 | 6.3 / 279 | 20.8 / 159 | 16.1 / 167 | 15.6 / 279 |
| 64 | 19.5 / 2,079 | 77.3 / 288 | 9.7 / 567 | 52.8 / 191 | 28.5 / 231 | 38.1 / 311 |
| 256 | 69.5 / 8,415 | 304.5 / 384 | 63.0 / 2,295 | 178.4 / 287 | 107.0 / 327 | 133.1 / 407 |
| 1,024 | 322.3 / 33,759 | 1,545.3 / 480 | 230.5 / 9,207 | 546.2 / 383 | 379.3 / 423 | 589.8 / 503 |
| 4,096 | 1,116.7 / 135,135 | 7,677.9 / 576 | 694.7 / 36,855 | 2,374.3 / 479 | 1,601.3 / 519 | 1,483.0 / 599 |

Reading: an inline list's element proof grows with the list (every other element travels with it) while a collection's stays within 600 bytes up to 4,096 elements; the collection costs about three to seven times the inline hashing for a full build (debug-build timings, noisy at the microsecond level), and a fork that changes one element re-hashes only `height + 2` digests instead of the whole list. At 16 elements the inline proof is already 2.6 times the collection's for messages and the inline hash cost is still single-digit microseconds, so lists up to 16 stay inline and longer ones become collections (the starting proposal). For value chunks, 8 gives the smallest proofs but 16 hashes about a third faster at 1,024 and 4,096 elements for proofs within about 10% of the smallest, and 32 is slower to prove with no hashing gain at most sizes: the chunk size is 16.

### 4.5 `ProtoArcProfile` & bare roots (`core/E5.F42`)

A schema-free commitment profile (`ProtoArcProfile`, wire magic `PARC3`, version `1`) pairs with **bare** format-v3 roots (`ProfiledRoots`: `(AlgorithmId, TreeHash)` in canonical ascending algorithm order) rather than wrapping stored node blocks or root hashes:

```text
tail         := u8 redaction_mode
              | varint inline_bytes_threshold | varint chunk_size | varint arity
              | varint list_threshold (16) | varint list_chunk_size (16)

profile      := "PARC3" | u8 version (1) | u8 alg_len | alg_id[alg_len] (ascending, unique)
              | tail

profile_roots := profile | (u8 alg_id | digest[32])[alg_len]
```

**`PARC3` vs `PATD` v2:** `PARC3` (`ProtoArcProfile`, v1, in `protoarc-rule`) is the multi-algorithm commitment profile (`1..=8` algorithms) used for `ProfiledRoots`, `algorithm_set_digest` (`Q21`), and multi-algorithm dehydration/migration. `PATD` (`TreeDesc`, v2, in `protoarc-tree` and exposed by the `protoarc-c` ABI) is the single-algorithm descriptor (`"PATD" | u8 version (2) | u8 alg_id | tail`) used to open one stored tree (`ColdView::open`, `BuffaTree`, `ProstTree`, C ABI), derived from a profile via `TreeDesc::from_profile(profile, alg)` or lifted via `TreeDesc::to_profile()`. Both formats share the exact same canonical `tail` layout and encoder/decoder (`encode_profile_tail_into` / `decode_profile_tail`).

**`ProfiledRoots` stored encoding (`ProfiledRoots::{encode, decode}`):** Canonical `PARC3` profile bytes immediately followed by `alg_len` bare 33-byte `TreeHash` entries (`u8 alg_id || [u8; 32] digest`) in ascending `AlgorithmId` order. Decoding validates the `PARC3` prefix, exact byte length (no truncation or trailing bytes), and 1:1 matching of each entry's `alg_id` to `profile.algorithms()`.

1. **Published roots stay bare (`Q20`):** Adding or removing an algorithm from `ProtoArcProfile` never alters the bare v3 `TreeHash` under any other algorithm (`ProfiledRoots` under `[SHA256]` vs `[SHA256, BLAKE3]` produces identical bare SHA-256 roots and identical SHA-256 stored blocks).
2. **Algorithm-set digest (`Q21`):** Per the owner's 28 Nov `Q21` (`profile-digest-scope`) decision, `ProtoArcProfile::algorithm_set_digest` hashes `TAG_PROFILE_ALGS || u8(alg_len) || alg_ids[..alg_len]` (`TAG_PROFILE_ALGS = b"protoarc:v3:profile:algs"`), committing strictly to the canonical algorithm set while remaining invariant to `redaction_mode`, `chunk_config`, caches, and reader options. Because `chunk_config` is not recorded in stored root blocks, `(algorithm_set_digest, root)` does not pin how the root was chunked; callers carry the full `ProtoArcProfile` / `TreeDesc` when opening or verifying a cold tree.
3. **Every carried field is enforced:** `ProtoArcProfile::new` and `PARC3` decoding validate at most 8 (`1..=8`) unique, strictly ascending, non-zero `AlgorithmId`s (extension non-zero ids `3..=255` are allowed alongside `1` SHA-256 and `2` BLAKE3), `RedactionMode`, `ChunkTreeConfig`, and format-v3 `COLLECTION_THRESHOLD` / `COLLECTION_CHUNK_SIZE`. `ProfiledRoots::from_proto_arc*` and `ProfiledRoots::dehydrate_into*` enforce matching `mode` and `chunk_config` against `ProtoArc`; `open_cold_view`, `open_store_backed`, and `TreeDesc::from_profile` enforce declared algorithm membership and supply `mode` and `chunk_config` when verifying stored blocks on read.

---

## 5. Normative Deterministic Test Vectors (SHA-256, and BLAKE3 for 10–12)

All vectors below are cross-checked in `crates/protoarc-rule/tests/spec_vectors.rs`; the list collection vectors (7–9) were computed by an independent implementation of §4.3, and vectors 10 and 11 are checked against their preimages hashed directly with `sha2` and `blake3`.

1. **Empty `Message`**:
   - `body` (2 B): `00 00`
   - `stored_block` (`PA3M`, 6 B): `50 41 33 4d 00 00`
   - `hash_input` (21 B): `b"protoarc:v3:message" || 00 00`
   - SHA-256: `SHA256(b"protoarc:v3:message\x00\x00")`

2. **`Sub { x: 7, y: "0123456789abcdef" }`** (with `inline_bytes_threshold >= 16`):
   - `body` (27 B): `02 01 02 07 00 00 00 02 0b 10 30 31 32 33 34 35 36 37 38 39 61 62 63 64 65 66 00`
   - `stored_block` (`PA3M`, 31 B): `50 41 33 4d || body`
   - `hash_input` (46 B): `b"protoarc:v3:message" || body` (fits in 1 SHA-256 compression block)
   - SHA-256: `270688feb86868768859e3cd20d7353ba8287c16838afda8b49c0348aec6f31c`

3. **Exact-bit floats (`f32` and `f64`)**:
   - `+0.0` (`0x00000000` / `0x0000000000000000`), `-0.0` (`0x80000000` / `0x8000000000000000`), `NaN_1`, and `NaN_2` produce 4 distinct `TreeHash`es.

4. **Chunk-tree non-collision** (with `ChunkTreeConfig { inline_bytes_threshold: 8, chunk_size: 4, arity: 2 }`):
   - 10-byte payload (`> 8`) splits into 3 chunks (`4 + 4 + 2`), reduces 2 internal levels, commits `varint(10)` at outer root, and produces distinct digests from any inline or single-chunk encoding.

5. **Collection root non-collision**:
   - `len = 0` (`None`) != `len = 1` (`Some(empty_node_hash)`) != `5-leaf` != `2-bucket-leaf`.

6. **Negative vectors (must be rejected)**:
   - Duplicate field numbers, descending field numbers, field number `0`, non-minimal varints (`[0x81, 0x00]`), trailing bytes, non-ascending or heterogeneous `MapKey`s, nested `Repeated`/`Map`, invalid UTF-8, invalid bool byte `0x02`, and truncated lengths.

7. **Inline list at the threshold** (`{ 1: [int32 0, 1, ..., 15] }`, 16 elements):
   - `stored_block`: `5041334d01010e10` followed by `02 || i32le(i)` for `i = 0..15`, then `00`
   - SHA-256: `376207c0293a064754733dd920cad1a93e4b802fdae62617df451b27f76c6011`

8. **List collection of scalars** (`{ 1: [int32 0, 1, ..., 16] }`, 17 elements, two chunk leaves of 16 and 1):
   - last chunk leaf block: `50413353010210000000`, hash `1aa12e0e0fab4629bab051d0790a03c145767115cea404542717a14eace91acb`
   - list root block: `504133430211f9833f499a41af66c955317410d590ecacc4cfb82a656d82addc76dc75fbd3e4`
   - `list_root`: `47e0eafde2bb632c294561ce053cf20519dec56f8807d0267aec41c86fb0dae9`
   - `stored_block`: `5041334d01011011 || list_root || 00`
   - SHA-256: `c0cc8d9aaa260860fcfb6dab93e0abc2c31a829509b8012591051a0f2fc71fa4`

9. **List collection of messages** (`{ 1: [message digests [i; 32] for i = 0..16] }`, 17 leaves, levels 17 → 5 → 2 → 1):
   - list root block: `5041334301110cc575e02a34a4dd5a1c0ce2a1f232e41972a7ff7b5556bc87d27429c252141c`
   - `list_root`: `699af0dff19ca4a0faccb1869029560f1601131c6fd8971d7c43f912e38b843a`
   - `stored_block`: `5041334d01011011 || list_root || 00`
   - SHA-256: `fe05e3451d8ad6080dc529cb863916ecfd626425045d0c999a474630bb0c59a4`

10. **Mode `PLAIN_HASH` node** (`{ 1: int32 7, 2: "0123456789abcdef", 3: [int32 1, 2], 4: { "a": true } }`, §4.4; built from its preimages by hand in the test):
   - stored block: `PH3M` followed by the same body as under `NONE`
   - SHA-256: `a9d8c4a0a4715c1f14fe1cc0354c1c1a98fe7fd8709dbaa4b706954bd521af49`
   - BLAKE3: `fda297174c30c323820df803f997cf3f17c3926bb6fdf710a98bf2a151d6d4ad`
   - A stub of field 2, of element 0 of field 3 or of the map value gives the same digest; the same stub with another kind does not, at a field entry, a list element or a map value; the same stub under `NONE` is refused.

11. **Mode `PLAIN_HASH` list collection** (`{ 1: [int32 0, 1, ..., 16] }`, two chunk leaves over element kinds and digests; a chunk element stub with another kind changes the digest):
   - SHA-256: `44a3d84a26cd5bf240ee4811db7e328e122a00cb284134ce9ba4e943f3dafddd`
   - BLAKE3: `bec5c93f404bd3ef5e002c08334d1260ba2717efb3e758cc1865169872a6474b`

12. **`ProtoArcProfile` (`PARC3` v1)** (`algorithms = [SHA256, BLAKE3]`, `mode = NONE`, `ChunkTreeConfig(64, 4096, 4)`, §4.5):
   - canonical bytes (`16` B): `50415243330102010200408020041010`
   - `algorithm_set_digest` preimage: `protoarc:v3:profile:algs || 0x02 || 0x01 || 0x02`
   - SHA-256: `2e407a83eaeb99864572d18b60ee757b0fa302f3e68ad2f9eba41a8c24ccf2ae`
   - BLAKE3: `9c8ec70a17c1c27b6cb26031eba421951b7e3ee8b44c6bea5e46297531f3bf8d`
   - Invariant to `RedactionMode` and `ChunkTreeConfig` changes, and preserves bare SHA-256 tree roots when BLAKE3 is added (`ProfiledRoots` under `[SHA256]` vs `[SHA256, BLAKE3]`).
