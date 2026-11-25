# `protoarc-rule` Specification (`protoarc:v2`)

Status: **v2** (`#![no_std]`, `sha2`-only core rule crate; MSRV `1.88`).

---

## 1. Scope and Design Rulings

`protoarc-rule` defines the normative structural tree-hash rules, compact unified node-body / stored-block format, and `#![no_std]` proof and update-witness verifiers for ProtoArc v2 (`quneiform/protoarc#3`, `quneiform/qune#189`).

### Ruled Items
1. **Exact-bit floats**: `Float` (`f32`) and `Double` (`f64`) scalars are hashed by exact IEEE-754 bits (`to_bits()`). Neither `-0.0` nor NaN payloads are folded.
2. **Literal domain tags in hasher input only**: Domain-separation tags are fed literally into the hasher and never written into `PAB3`/`PABB` stored blocks or onto the protobuf wire.
3. **Compact unified body**: The stored block body equals the hash input body:
   - `NodeKind::Message`: `hash_input = b"protoarc:v2:message" || body`, `stored_block = b"PAB3" || body`
   - `NodeKind::Bucket`: `hash_input = b"protoarc:v2:bucket" || body`, `stored_block = b"PABB" || body`
4. **Large `bytes` (and `string`) chunk trees**: Values exceeding `inline_bytes_threshold` enter the parent node by their 32-byte chunk-tree root digest, computed with distinct leaf, internal-node, and length-committed outer-root domain tags.
5. **Multi-algorithm roots**: The rule is parameterized over `RuleHasher` / `HasherAlg` and `AlgorithmId`. Within a single root calculation, every nested child `Message`, `BytesTree`, `StringTree`, and `Collection` digest is computed under that same algorithm. One cut may carry multiple roots across algorithms.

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
| `TAG_MESSAGE` | `b"protoarc:v2:message"` | 19 B | Message node hash prefix |
| `TAG_BUCKET` | `b"protoarc:v2:bucket"` | 18 B | Internal Merkle bucket node hash prefix |
| `TAG_COLLECTION` | `b"protoarc:v2:collection"` | 22 B | Collection root (`len` + optional inner root) |
| `TAG_BYTES_ROOT` | `b"protoarc:v2:bytes"` | 17 B | Inline bytes leaf or chunk-tree outer root |
| `TAG_BYTES_CHUNK_LEAF` | `b"protoarc:v2:bytes:leaf"` | 22 B | Bytes chunk leaf |
| `TAG_BYTES_CHUNK_NODE` | `b"protoarc:v2:bytes:node"` | 22 B | Bytes chunk internal node |
| `TAG_STRING_ROOT` | `b"protoarc:v2:string"` | 18 B | Inline string leaf or chunk-tree outer root |
| `TAG_STRING_CHUNK_LEAF` | `b"protoarc:v2:string:leaf"` | 23 B | String chunk leaf |
| `TAG_STRING_CHUNK_NODE` | `b"protoarc:v2:string:node"` | 23 B | String chunk internal node |
| `TAG_UNKNOWN_SECTION` | `b"protoarc:v2:unknown"` | 19 B | Reserved unknown-field section tag |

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
| `0x0E` | `Repeated` | `count:varint(u64) || value{count}` | Nested `0x0E`/`0x0F` rejected |
| `0x0F` | `Map` | `count:varint(u64) || (map_key value){count}` | Uniform strictly ascending `map_key`; nested `0x0E`/`0x0F` rejected |

### 3.2 `map_key` Encoding (`MapKeyTag`)

| Tag | Variant | Payload | Ordering |
|---|---|---|---|
| `0x01` | `Bool` | `u8` (`0x00` or `0x01`) | `false < true` |
| `0x02` | `Int` | `8B LE` (`i64::to_le_bytes()`) | Signed numeric ascending |
| `0x03` | `Uint` | `8B LE` (`u64::to_le_bytes()`) | Unsigned numeric ascending |
| `0x04` | `String` | `l:varint(u64) || utf8[l]` | Bytewise UTF-8 lexicographical |

Both `hash_node` (via `BodyEncoder`) and `decode_node_body` reject `field_number == 0`, duplicate or descending field numbers, duplicate or descending map keys, heterogeneous map key types, nested collections, invalid UTF-8, invalid bool bytes, and non-minimal varints.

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

### 4.2 Collection Root
- `len == 0`: `H(b"protoarc:v2:collection" || varint(0))`
- `len > 0`: `H(b"protoarc:v2:collection" || varint(len) || inner_root[32])`

---

## 5. Normative Deterministic Test Vectors (SHA-256)

All vectors below are cross-checked in `crates/protoarc-rule/tests/spec_vectors.rs`:

1. **Empty `Message`**:
   - `body` (2 B): `00 00`
   - `stored_block` (`PAB3`, 6 B): `50 41 42 33 00 00`
   - `hash_input` (21 B): `b"protoarc:v2:message" || 00 00`
   - SHA-256: `SHA256(b"protoarc:v2:message\x00\x00")`

2. **`Sub { x: 7, y: "0123456789abcdef" }`** (with `inline_bytes_threshold >= 16`):
   - `body` (27 B): `02 01 02 07 00 00 00 02 0b 10 30 31 32 33 34 35 36 37 38 39 61 62 63 64 65 66 00`
   - `stored_block` (`PAB3`, 31 B): `50 41 42 33 || body`
   - `hash_input` (46 B): `b"protoarc:v2:message" || body` (fits in 1 SHA-256 compression block)
   - SHA-256: `29c2e0658b22189c8df3bd792f5da0eef4f55aaa6c3e0ef1cbbc22c43b970585`

3. **Exact-bit floats (`f32` and `f64`)**:
   - `+0.0` (`0x00000000` / `0x0000000000000000`), `-0.0` (`0x80000000` / `0x8000000000000000`), `NaN_1`, and `NaN_2` produce 4 distinct `TreeHash`es.

4. **Chunk-tree non-collision** (with `ChunkTreeConfig { inline_bytes_threshold: 8, chunk_size: 4, arity: 2 }`):
   - 10-byte payload (`> 8`) splits into 3 chunks (`4 + 4 + 2`), reduces 2 internal levels, commits `varint(10)` at outer root, and produces distinct digests from any inline or single-chunk encoding.

5. **Collection root non-collision**:
   - `len = 0` (`None`) != `len = 1` (`Some(empty_node_hash)`) != `5-leaf` != `2-bucket-leaf`.

6. **Negative vectors (must be rejected)**:
   - Duplicate field numbers, descending field numbers, field number `0`, non-minimal varints (`[0x81, 0x00]`), trailing bytes, non-ascending or heterogeneous `MapKey`s, nested `Repeated`/`Map`, invalid UTF-8, invalid bool byte `0x02`, and truncated lengths.
