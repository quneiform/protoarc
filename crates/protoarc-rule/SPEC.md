# `protoarc-rule` Specification (commitment format v3)

Status: **v3, unreleased** (`#![no_std]`, `sha2`-only core rule crate; MSRV `1.88`). Format v3
is released once, as protoarc `0.2.0`, after core/E5.3.1; until then the crate is `0.2.0-pre.1`
and the format may still change (core/E5.1.1 and core/E5.3.1 add redaction modes).

---

## 1. Scope and Design Rulings

`protoarc-rule` defines the normative structural tree-hash rules, compact unified node-body / stored-block format, and `#![no_std]` proof and update-witness verifiers for ProtoArc commitment format v3 (`quneiform/protoarc#3`, `quneiform/qune#189`, core/E5.0.2).

### Ruled Items
1. **Exact-bit floats**: `Float` (`f32`) and `Double` (`f64`) scalars are hashed by exact IEEE-754 bits (`to_bits()`). Neither `-0.0` nor NaN payloads are folded.
2. **Literal domain tags in hasher input only**: Domain-separation tags are fed literally into the hasher and never written into stored blocks or onto the protobuf wire.
3. **Compact unified body**: The stored block body equals the hash input body:
   - `NodeKind::Message`: `hash_input = b"protoarc:v3:message" || body`, `stored_block = b"PA3M" || body`
   - `NodeKind::Bucket`: `hash_input = b"protoarc:v3:bucket" || body`, `stored_block = b"PA3B" || body`
4. **Large `bytes` (and `string`) chunk trees**: Values exceeding `inline_bytes_threshold` enter the parent node by their 32-byte chunk-tree root digest, computed with distinct leaf, internal-node, and length-committed outer-root domain tags.
5. **Multi-algorithm roots**: The rule is parameterized over `RuleHasher` / `HasherAlg` and `AlgorithmId`. Within a single root calculation, every nested child `Message`, `BytesTree`, `StringTree`, and `Collection` digest is computed under that same algorithm. One cut may carry multiple roots across algorithms.
6. **List collections** (format v3, §4.3): a repeated field with more than `COLLECTION_THRESHOLD` elements is committed as a 4-ary Merkle collection with its length; at or below the threshold it stays inline. The threshold and the chunk size are format constants, written into the list domain tags.
7. **Every block kind has a v3 magic** (§3.3). A v3 reader refuses the five format v2 magics (`PAB3`, `PABB`, `PABL`, `PABN`, `PABR`) with `RuleError::UnsupportedFormatVersion { version: 2 }`, naming the version.

### Explicitly Open / Unsettled Items (Not Frozen in Code)
1. **Chunk-tree constants** (`inline_bytes_threshold`, `chunk_size`, `arity`): `ChunkTreeConfig` has **no** `Default` implementation in `protoarc-rule`; all three parameters are caller-supplied.
2. **Keyed map structure**: The internal radix-bucket representation of `MerkleMap` and `KeyedMap*` proofs is encapsulated and provisional.
3. **Naming of hash algorithms beyond SHA-256**: `HashAlgorithm` (`#[non_exhaustive]`) defines **only** `Sha256 = 1`; additional algorithms are referenced by opaque non-zero `AlgorithmId(u8)` without naming.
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

The standalone `MerkleCollection` and the provisional `MerkleMap` keep their bucket-node structure under this root. List fields use §4.3.

So format v3 has two 4-ary length-committed collection commitments: this bucket-node root and the list rule of §4.3. The plan for core/E5.0.2 said list fields would use `MerkleCollection` generalized; they use a new rule instead, and `MerkleCollection` was not moved onto it. Whether to move it (message leaves by digest, the §4.3 tags and blocks) or keep both is open, and is to be recorded as an owner decision before core/E5.1.1 builds on this format. Nothing in hashing, the store, proofs, the wire codec, C or CEL uses the standalone `MerkleCollection` today.

### 4.3 List Collections

Format constants: `COLLECTION_THRESHOLD` = 16, `COLLECTION_CHUNK_SIZE` = 16, `COLLECTION_ARITY` = 4.

A repeated field with `len <= COLLECTION_THRESHOLD` elements is encoded inline (`0x0E`). With `len > COLLECTION_THRESHOLD` its parent body holds `0x10 || varint(len) || list_root[32]`, where:

1. **Leaves.** If the elements are messages, each element's message digest is one leaf (`leaf_kind = 1`), unwrapped. Otherwise (scalars, `bytes`, `string`; `leaf_kind = 2`) consecutive elements are packed into chunk leaves of `COLLECTION_CHUNK_SIZE` elements, the last chunk holding the rest: chunk `j` holds elements `16j .. min(16j + 16, len)` and its leaf is `H(TAG_LIST_CHUNK || varint(n) || value{n})`, each `value` encoded exactly as an inline repeated element (§3.1; a `bytes`/`string` element above `inline_bytes_threshold` enters by its chunk-tree digest, tag `0x0A`/`0x0C`). A list mixing message and non-message elements has no collection form and is refused (`RuleError::MixedCollection`); at or below the threshold it stays inline as in v2.
2. **Nodes.** The leaves are grouped four at a time, level by level, the last group of a level holding what is left; each group becomes `H(TAG_LIST_NODE || varint(k) || child_0 || ... || child_{k-1})`. A level of one digest is the inner root (a single leaf is its own inner root).
3. **Root.** `list_root = H(TAG_LIST_ROOT || leaf_kind:u8 || varint(len) || inner_root)`.

So the shape is fixed by `len` and `leaf_kind`: `leaves = len` (messages) or `ceil(len / 16)` (values), and `height = ceil(log4(leaves))` node levels. An element inclusion proof (`CollectionSiblings::Collection`) carries, per node level, the other digests of its group (at most three), so at most `3 × height` sibling digests, plus for a value chunk the other elements of that chunk; message elements carry no other element's value. A reader using another threshold or chunk size computes other tags, so it fails verification rather than computing a plausible root. `RepeatedView::collection_digest` lets a view hand over an already computed `list_root`, as `visit_bytes_digest` does for a chunked value.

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

---

## 5. Normative Deterministic Test Vectors (SHA-256)

All vectors below are cross-checked in `crates/protoarc-rule/tests/spec_vectors.rs`; the list collection vectors (7–9) were computed by an independent implementation of §4.3.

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
