# Core Algorithms in ProtoArc

ProtoArc combines persistent data structures, deterministic Merkle commitments, algebraic mask tracking, cold-spine ordered indexes, and OS-enforced immutable storage into a single composable library for verifiable, structurally shared Protocol Buffer trees. This document maps each subsystem in ProtoArc 0.9.2 to the exact algorithms and data structures it uses, where they live in the workspace, what time and space bounds they provide, and why each design was chosen over common alternatives.

For normative wire encodings and byte layouts, see [SPEC.md](SPEC.md) and [crates/protoarc-rule/SPEC.md](crates/protoarc-rule/SPEC.md). For an interactive walkthrough of these algorithms with live examples, open [docs/protoarc-tour.html](docs/protoarc-tour.html).

---

## 1. System Map: Algorithms by Layer

| Layer | Subsystem | Primary Data Structure / Algorithm | Complexity | Source |
|---|---|---|---|---|
| Verifier kernel | Canonical hashing and chunk trees | Domain-separated streaming hash + 4-ary stack-reduced chunk tree | O(N) time, O(log₄ N) stack, 0 heap | [protoarc-rule/src/chunk.rs](crates/protoarc-rule/src/chunk.rs), [codec.rs](crates/protoarc-rule/src/codec.rs) |
| Verifier kernel | Selective disclosure redaction | Fixed 32-byte digest slots (`PlainHash`) + `PH3H` hidden chunk markers | O(fields) per node, O(log₄ N) chunk open | [protoarc-rule/src/codec.rs](crates/protoarc-rule/src/codec.rs), [proof.rs](crates/protoarc-rule/src/proof.rs) |
| Verifier kernel | Zero-serde transition proofs | Sparse `Radix16V1` witness updates + deterministic `proof.proto` codec | O(k log₁₆ N) hashes per update | [protoarc-rule/src/proof.rs](crates/protoarc-rule/src/proof.rs), [cut_index.rs](crates/protoarc-rule/src/cut_index.rs) |
| Tree engine | Persistent CoW trees | Path-copying `Arc<ProtoNode>` + `OnceLock` SHA-256 hash cache | O(depth) edit, O(1) fork | [protoarc-tree/src/node.rs](crates/protoarc-tree/src/node.rs) |
| Tree engine | Canonical diff normalizer | Prefix-trie precedence DAG + Kahn min-heap topological sort | O(E log E + E · depth) | [protoarc-tree/src/draft.rs](crates/protoarc-tree/src/draft.rs) |
| Tree engine | Sub-chunk byte patching | `PatchTree` (`PFD2`) fixed-width overwrite + connected-span compose | O(log₄ N + dirty chunks) | [protoarc-tree/src/patch_tree.rs](crates/protoarc-tree/src/patch_tree.rs), [byte_range.rs](crates/protoarc-tree/src/byte_range.rs) |
| Tree engine | Large lists and maps | 4-ary `MerkleCollection` / 16-way `Radix16V1` `MerkleMap` (`CompactChildren`) | O(log₄ N) list, O(log₁₆ N) map | [protoarc-tree/src/merkle_collection.rs](crates/protoarc-tree/src/merkle_collection.rs) |
| Mask algebra | Boolean regions and annotations | Signed Möbius-inversion `MaskTree<i32>` + dense u128 bitset fast path | ~1 ns (u128), O(log N + k) general | [protoarc-tree/src/mask_tree.rs](crates/protoarc-tree/src/mask_tree.rs), [protoarc-wire/src/mask_algebra.rs](crates/protoarc-wire/src/mask_algebra.rs) |
| Mask algebra | Region hashing and privacy | Frame-law additive `region_hash` + BLAKE3 KDF/XOF `ClassEpochKey` + `SaltedRecordTree` | O(touched boundary) | [protoarc-tree/src/region_hash.rs](crates/protoarc-tree/src/region_hash.rs), [sieve.rs](crates/protoarc-tree/src/sieve.rs), [exposure.rs](crates/protoarc-tree/src/exposure.rs) |
| Ordered & spatial | Cold-spine ordered indexes | 16-way compressed nibble-radix Patricia trie (`PA3B`) + upward suction | O(Δ log₁₆ N) cold I/O, O(1) RAM mirror | [protoarc-tree/src/ordered.rs](crates/protoarc-tree/src/ordered.rs) |
| Ordered & spatial | Split-invariant folding | Cold Patricia root folding (`fold_cold_roots`) + `FoldedBlockReader` | O(S · shared spine) reads | [protoarc-tree/src/ordered.rs](crates/protoarc-tree/src/ordered.rs) |
| Ordered & spatial | 1D–4D spatial queries | 64-bit Morton Z-order interleaving + exact 256-bit gap-prioritized max-heap | O(max_ranges log max_ranges) | [protoarc-tree/src/morton.rs](crates/protoarc-tree/src/morton.rs) |
| Demand & cache | Demand poset and generic cache | `FunctorDemand` Z-set deltas + split `BTreeMap` LRU + bounded dead-weak probe | O(log N) evict, O(d) Cut pin/release | [protoarc-tree/src/functor.rs](crates/protoarc-tree/src/functor.rs), [watch.rs](crates/protoarc-tree/src/watch.rs) |
| Storage | Speculative arena & slabs | Generation-qualified `CasArena` (`EpochScope`) + `O_RDONLY`/`memfd` `MmapProtectedSlab` | O(slabs) epoch drop, 0-copy reads | [protoarc-tree/src/arena.rs](crates/protoarc-tree/src/arena.rs), [protected_slab.rs](crates/protoarc-tree/src/protected_slab.rs) |
| Storage | Durable providers & verification | Persistent 16-way HAMT (`MemProvider`), 6-table Redb/SQLite/Fjall, fail-closed `verify_closure` | O(1) snapshot, O(V + E) closure audit | [protoarc-tree/src/provider.rs](crates/protoarc-tree/src/provider.rs), [persistent.rs](crates/protoarc-tree/src/persistent.rs) |
| Codecs & MultiRep | Wire, JSON, MultiRep, ArcStar | Slice-indexed `CompiledSchema`, i128 decimal canonicalizer, bipartite `RepArena` (`PARM`), `protoarc-view` | O(1) field lookup, O(Δ log₁₆ N) rep commit | [protoarc-wire/src/compiled_schema.rs](crates/protoarc-wire/src/compiled_schema.rs), [json.rs](crates/protoarc-wire/src/json.rs), [protoarc-tree/src/multirep.rs](crates/protoarc-tree/src/multirep.rs) |
| Distributed | Hard + soft locality DB | Disclosure-plane hard domains + 2D Morton soft splits + TrueTime 2PC `delivery_roots` | 1-round local write, 0 global roots | [examples/padb/src/](examples/padb/src/db.rs) |

---

## 2. Canonical Merkle Hashing and Anti-Malleability

ProtoArc's smallest trusted computing base is protoarc-rule: a `#![no_std]` crate with zero serialization framework dependencies that defines the canonical byte encoding, domain-separated hashing, and offline proof verifiers shared by native nodes, WebAssembly clients, and zkVM guests.

### Multi-Algorithm Abstraction and Profiles

Every `TreeHash` carries a 1-byte non-zero `AlgorithmId` alongside a 32-byte digest: SHA-256 (`1`), BLAKE3 (`2`), and Keccak-256 (`3`, Ethereum/Jolt 0x01 padding). Two traits serve distinct execution environments:

- `RuleHasher` is a zero-allocation, monomorphized streaming trait (`new`, `update`, `finalize`) for `#![no_std]` code and zkVM precompile hooks (where the guest plugs in a hardware SHA-256 or Keccak-256 precompile).
- `HasherAlg` is an object-safe dynamic facade used in host code (`protoarc-tree`, `protoarc-wire`) so storage providers and multi-algorithm caches can switch hashers at runtime.

`ProtoArcProfile` (`PARC3`, v1 inline maps, v2 `Radix16V1` maps) commits the active algorithm set (`protoarc:v3:profile:algs`) and full parameter bundle (`protoarc:v3:profile:full`) so mismatched verifier configurations fail closed.

### Stored-Block Magics and Strict Domain Separation

Format v3 assigns every block kind its own 4-byte stored magic and its own literal ASCII hash domain-separation tag:

| Block Class | Mode None Magic | Mode PlainHash Magic | Hash Domain Tag Prefix |
|---|---|---|---|
| Message / bucket node | `PA3M` / `PA3B` | `PH3M` / `PH3B` | `protoarc:v3:{message,bucket}` / `protoarc:v3:ph:{message,bucket}` |
| List collection (root / node / chunk) | `PA3C` / `PA3N` / `PA3S` | `PH3C` / `PH3N` / `PH3S` | `protoarc:v3:list:*` / `protoarc:v3:ph:list:*` |
| Promoted `Radix16V1` map root | `PA3X` | — | `protoarc:v3:map:radix16:v1` |
| Byte / string chunk tree (root / node / leaf) | `PA3R` / `PA3I` / `PA3L` | shared (mode-agnostic) | `protoarc:v3:{bytes,string}[:{leaf,node}]` |
| Hidden chunk store marker | — | `PH3H` | Stored under `H("protoarc:v3:ph:list:hidden" \|\| chunk_digest)` |

Legacy format v2 magics (`PAB3`, `PABB`, `PABL`, `PABN`, `PABR`) are recognized and refused with `RuleError::UnsupportedFormatVersion { version: 2 }`.

**Why separate magics and tags for every structural role?** Separate tags prevent cross-role second-preimage attacks (for example, submitting a raw `bytes` blob whose payload happens to parse as a `PA3M` message, or presenting a `string` chunk tree as `bytes`). Separate magics allow storage verifiers (`verify_protoarc_block`) to classify and reject mistyped blocks before touching application code.

### Canonical Body Encoding and Anti-Malleability

A `PA3M` or `PA3B` body is serialized as:

```text
body := varint(field_count)
        (varint(field_num) || field_kind_tag:u8 || encoded_payload){field_count}
        varint(unknown_count)
        unknown_field{unknown_count}
```

The decoder (`crates/protoarc-rule/src/codec.rs`, `varint.rs`) enforces strict anti-malleability invariants:

1. **Minimal LEB128 varints:** `read_varint_u64` rejects overlong encodings (trailing zero continuation bytes) and values exceeding 64 bits.
2. **Strictly ascending field numbers and map keys:** `field_num > prev` and uniform `MapKeyTag` keys in strict ascending order eliminate permutation ambiguity.
3. **Exact IEEE-754 bit preservation:** `float` and `double` fields serialize as fixed little-endian bit patterns without folding `-0.0` to `+0.0` or canonicalizing NaN payloads, preserving exact Protobuf wire semantics. `bool` must be strictly `0` or `1`; strings must be valid UTF-8.
4. **Canonical thresholds:** Inline vs. chunked bytes/strings (`inline_bytes_threshold = 256`), inline vs. collection lists (`COLLECTION_THRESHOLD = 16`), and inline vs. `Radix16V1` maps (`MAP_COLLECTION_THRESHOLD = 16`) are enforced as exact bijections; a 17-element inline list or a 257-byte inline string is rejected.
5. **Bounded depth and zero trailing bytes:** Recursion caps at `DEFAULT_MAX_DECODE_DEPTH = 64` and every block must end cleanly at EOF.

### 4-Ary Stack-Reduced Byte and String Chunk Trees

Payloads above `inline_bytes_threshold` (256 bytes in the provisional configuration) split into 4 KiB leaves (`chunk_size = 4096`) combined into a balanced 4-ary tree (`arity = 4`), wrapped in a length-committed root:

```text
leaf_digest = H("protoarc:v3:{bytes,string}:leaf" || varint(len) || leaf_bytes)
node_digest = H("protoarc:v3:{bytes,string}:node" || varint(k)   || child_0 || ... || child_{k-1})
root_digest = H("protoarc:v3:{bytes,string}"      || varint(total_len) || top_digest)
```

`hash_chunk_tree` (`crates/protoarc-rule/src/chunk.rs`) computes this tree in a single streaming pass using a fixed stack accumulator (`MAX_STACK_ARITY = 32`, `MAX_LEVELS = 64`): O(N) time, O(arity · log_arity N) stack bytes, and zero heap allocations.

**Why 4-ary instead of binary or 16-ary?** Binary trees double the height and internal block count for multi-megabyte attachments; 16-ary trees require up to 15 sibling digests (480 bytes) per level in a `ByteRangeProof`. A 4-ary tree reaches 64 MiB in 7 levels while needing at most 3 sibling hashes (96 bytes) per level, balancing proof size against cold-update fanout.

### RedactionMode None vs. PlainHash and SaltedRecordTree

- **`RedactionMode::None`:** Hashes `H(node_tag || body)` in one streaming pass. Only digest-bearing fields (`Message`, `BytesTree`, `StringTree`) can be withheld as cold hashes. This gives minimal hashing cost (~1 hash per message node) when subtree-granularity redaction suffices.
- **`RedactionMode::PlainHash`:** Hashes `H(ph_node_tag || varint(c) || (varint(n) || k || value_digest){c} || unknown_section)` where every inline scalar, string, list element, and map entry receives its own fixed 32-byte digest slot (`H("protoarc:v3:ph:value" || k || payload)`). Any individual scalar or list element can therefore be replaced by `FieldKindTag::Stub (0x11) || hidden_kind || digest[32]` — and any hidden list chunk by a `PH3H` marker — without altering the root hash.
- **Epoch-salted external commitments (`SaltedRecordTree`):** Unsalted `PlainHash` stubs remain vulnerable to offline dictionary probing on low-entropy fields (booleans, dates, national IDs). Rather than bloating the `#![no_std]` kernel, `crates/protoarc-tree/src/sieve.rs` layers `EpochSaltKey` (BLAKE3 `derive_key("protoarc:v04:epoch-salt-key")` + per-leaf keyed BLAKE3 salt over `(record_id, canonical_path)`) with a binary SHA-256 Merkle tree using domain-separated odd-node promotion (`protoarc:v3:salted:odd`, preventing CVE-2012-2459 duplicate-leaf malleability) and compact `PFS1` inclusion proofs. Destroying an epoch salt key breaks offline linking across epochs immediately.

---

## 3. Structural Sharing, Copy-on-Write Trees, and Diff Canonicalization

### Path-Copying ProtoNode and Lock-Free Hash Memoization

`ProtoArc` wraps an immutable `Arc<ProtoNode>` whose present fields live in a `BTreeMap<u32, FieldValue>` and whose child messages are `NodeRef::Hot(Arc<ProtoNode>)` or `NodeRef::Cold(ColdRef)` (`crates/protoarc-tree/src/node.rs`).

- **Copy-on-write edits:** Forking a field clones only the O(depth) ancestor spine from root to target; every untouched sibling subtree, byte buffer, list chunk, and map branch stays pointer-shared via `Arc::clone`.
- **Two-tier lazy hash cache (`NodeHashCache`):** The primary SHA-256 digest lives in a lock-free `OnceLock<AlgCacheEntry>` so repeated reads take a single atomic load with zero locking; secondary algorithms (`BLAKE3`, `Keccak-256`) live in an `RwLock<BTreeMap<AlgorithmId, AlgCacheEntry>>`.
- **Leaf and chunk digest inheritance:** On path-copy (`new_reusing_cache`), pointer-equal `Bytes` and `String` leaves carry their precomputed 4-ary chunk digests directly into the new node (`seed_leaf_digests`), and untouched list chunk trees carry their cached `CollectionLevels` (`seed_lists`).

### ProtoDraft: O(E log E + E · depth) Canonical FieldDiff Normalization

Because applications often mutate fields in arbitrary order, two clients applying the same independent edits in different orders should emit the exact same `FieldDiff`. Naive conflict detection checks every pair of edits for path overlap, costing O(E²) and stalling on large batch transactions.

`ProtoDraft::canonicalize_edits` (`crates/protoarc-tree/src/draft.rs`) computes the unique lexicographic normal form (up to swapping independent edits) in O(E log E + E · depth):

1. **Top-level field partitioning:** Group edits into `BTreeMap<u32, Vec<FieldEdit>>` since distinct top-level fields never conflict.
2. **Barrier splitting:** Within each field, split the sequence at ordering barriers (`is_top_field_barrier` — whole-field replacements or repeated-index removals/insertions that shift subsequent element indices). Edits cannot commute across a barrier.
3. **Prefix-trie fast path:** Insert each barrier-free segment into a `DiffTrieNode` prefix trie. If no path is an ancestor or duplicate of another (`!has_overlap`), sort directly by `FieldPath` in O(E log E).
4. **Precedence DAG + Kahn min-heap:** When ancestor/descendant overlaps exist, connect each edit to the trie's `last_terminal` ancestor and `active_descendants` set, then drain zero-indegree nodes using a `BinaryHeap<Reverse<(FieldPath, usize)>>` min-heap so the lexicographically smallest ready path always emits first.

### PatchTree (PFD2) and Sub-Chunk Fixed-Width Overwrites

`PatchTree` (`crates/protoarc-tree/src/patch_tree.rs`, framed with `"PAFD"` + version byte `2`) stores an overlap-free `BTreeMap<FieldPath, PatchOp>` supporting `Set`, `Remove`, and `BytePatches(Vec<BytePatchOp>)`.

- **Overwrite vs. Splice:** `BytePatchOp::Overwrite { offset, data }` preserves payload length and affects strictly `[offset .. offset + data.len())`, allowing `BytesChunkLevels::update_in_place` (hot) and `patch_cold_chunk_overwrites` (cold) to fetch and rehash only the dirty 4 KiB leaves and their 4-ary ancestors in O(log₄ N + dirty chunks). `BytePatchOp::Splice` shifts all trailing bytes, so its effect mask covers `[offset .. ∞)`.
- **Connected-span composition:** Composing two `PatchTree`s (`compose_via_connected_spans`) represents the first patch as an alternating timeline of `Orig` and `Lit` spans, cuts those spans at the second patch's boundaries, and merges adjacent modified regions — enabling exact undo via `apply_with_inverse` and tight `write_mask()` derivation without materializing the underlying bytes.

### 4-Ary MerkleCollection vs. 16-Way Radix16V1 MerkleMap

| Collection | Threshold | Branching | Node Representation | Routing / Order |
|---|---|---|---|---|
| List collection (`PA3C`/`PA3N`/`PA3S`) | `> 16` elements | 4-ary (`COLLECTION_ARITY = 4`) | 16-element chunk leaves (`COLLECTION_CHUNK_SIZE = 16`) | Dense positional index (`0..len`) |
| `MerkleCollection` | explicit | 4-ary (`MERKLE_ARITY = 4`) | `PA3B` bucket tree over `ProtoNode` leaves | Fixed-length positional index |
| `MerkleMap` (`Radix16V1`, `PA3X`) | `> 16` entries | 16-way nibble radix | `CompactChildren` (`u16` bitmap + dense packed slice) + `SingleLeaf` / `MultiLeaf` | Fixed `SHA-256("protoarc:v3:mapkey" \|\| key)` nibbles |

**Why fix `MerkleMap` nibble routing to SHA-256 even when committing with BLAKE3 or Keccak-256?** Fixing routing to SHA-256 means a single physical `Arc<MapTree>` topology serves every active commitment algorithm simultaneously without rebuilding a separate trie per hash function. `CompactChildren` replaces sparse 16-pointer arrays with a `u16` occupancy mask plus a `Box<[Arc<MapTree>]>` indexed by `popcount`, cutting memory overhead dramatically on sparse internal nodes. `SingleLeaf` stores 1-entry subtrees inline and canonically collapses upward on 2-to-1 deletion so the root is strictly history-independent.

For bulk updates, `MerkleMap::fork_batch` sorts incoming edits once by `(routing_digest, key, seq)` and slices contiguous buckets down the trie in O(B log B + B log₁₆ N), while `try_diff_entries` computes the exact difference between two versions in O(|Δ| log₁₆ N) by skipping `Arc::ptr_eq` and equal `Cold(TreeHash)` subtrees.

---

## 4. Mask Algebra, Möbius Inclusion-Exclusion, and Additive Region Hashing

### Open Four-Class Mask Algebra

`MaskTree<A>` (`crates/protoarc-tree/src/mask_tree.rs`) attaches algebraic annotations to arbitrary `(field_path × subscript × byte_range)` regions. Annotations sit in a four-tier hierarchy:

1. `CommutativeMonoid` (e.g., `CappedAddU64`, saturating counters)
2. `JoinSemilattice` (e.g., `Presence`, `BitsetOr`, `MinU64`, `MaxU64`)
3. `Lattice` (bounded meet + join)
4. `AbelianGroup` (e.g., `i32`, `i64`, `AddI64Vec`, `ZSet<T>` — invertible!)

Schema-declared custom algebras (`protoarc-wire/src/mask_algebra.rs`, field option `50402`) compose products along a deterministic class lattice (`AbelianGroup × AbelianGroup = AbelianGroup`, `Lattice × Lattice = Lattice`, and so on). Tier 2 user-supplied algebras are verified against associativity, commutativity, identity, idempotence, and inverse laws on finite witnesses (`verify_algebra_laws`) and pinned by a law receipt (`protoarc.algebra.law_receipt.v1`).

### RegionMask: Signed Möbius Inversion and the u128 Fast Path

Representing arbitrary boolean sets of field paths, list indices, map keys, and byte ranges poses a classic problem: how do you take the complement or difference of "all fields except `items[7]`" when `items` is an open collection whose cardinality is unknown or schema-free?

ProtoArc solves this with **Möbius inversion on the path poset** (`RegionMask` backed by `MaskTree<i32>`):

- Each node `q` in the trie stores an integer weight `w(q) ∈ ℤ` such that membership at any point `p` is the cumulative ancestor sum:
  ```text
  f(p) = sum_{q <= p} w(q)  ∈ {0, 1}
  ```
- "Everything except `items[7]`" is simply `w(root) = +1`, `w(items[7]) = -1` — two nodes, zero schema lookup, exact over unbounded collections.
- **Boolean closure (`mobius_pointwise`):** Union, intersection, difference, symmetric difference, and complement run in a single top-down pass that splits overlapping index and byte-range intervals into elementary non-overlapping breakpoints, evaluates the pointwise boolean function `f_out(p)`, computes unique canonical weights `w_out(p) = f_out(p) - sum_{q < p} w_out(q)`, drops zero weights, and coalesces identical adjacent intervals.
- **Dense `u128` bitmask fast path:** Most operational queries touch shallow whole fields in `1..=128`. `RegionMask` maintains an inline `dense_bits: Option<u128>` so `union` (`|`), `intersect` (`&`), `difference` (`& !`), `xor` (`^`), and `is_disjoint` (`(a & b) == 0`) execute in roughly 1 ns with zero allocation.
- **Range-skipping restriction (`mobius_restrict`):** Restricting an abelian-group `MaskTree<A>` to a `RegionMask` uses `BTreeMap::range(lo..hi)` to skip untouched key/index ranges in O(log N + k).
- **Hybrid overlap detector (`has_path_overlap`):** Uses `u128` bitmasks first, falls back to stack pairwise comparison for `E <= 48` edits, and switches to an O(E) `MaskTree<Presence>` trie for `E > 48`.

### Additive Region Hashing and the Frame Law

`region_hash` (`crates/protoarc-tree/src/region_hash.rs`, tag `protoarc:v4:region-hash`) hashes the projection of a `ProtoArc` onto any `RegionMask` `R` while guaranteeing three properties:

1. **Frame Law:** Any write whose `write_mask` is disjoint from `R` leaves `region_hash(arc, R)` bit-for-bit unchanged.
2. **Hot-vs-Cold parity:** A partially cold tree produces the exact same `region_hash(R)` as a fully hydrated tree.
3. **O(1) boundary short-circuiting:** `RegionMask::all()` returns `arc.root_hash(alg)` directly; any subtree wholly covered by `R` folds its cached `TreeHash` via a `REGION_KIND_WHOLE_*` discriminant without descending or hydrating. `region_hash_hydrating` loads only blocks straddling partial boundaries.

### Disclosure Planes, Scoped Domain Encryption, and Three-Level Exposure Accounting

- **`UseClassSieve` (`sieve.rs`):** Extracts per-field disclosure policies from `protoarc.sieve` protobuf options into `ProjectionMask`s, failing closed (`EmptyAuthorization`) whenever an authorization union is empty.
- **`ClassEpochKey` and `EncryptedBlockStore`:** Derives separate 32-byte encryption and MAC keys via keyed BLAKE3 (`protoarc:v04:class-epoch-enc`, `protoarc:v04:class-epoch-mac`) bound to `(shard_id, use_class, epoch)`, zeroized on `Drop`. Ciphertext uses a BLAKE3-XOF stream cipher with a 128-bit SIV-style deterministic nonce and a 32-byte constant-time keyed BLAKE3 MAC (`16 B nonce || ct || 32 B tag`), while storage keys are index-blinded via `BLAKE3_keyed(index_key, alg_id || hash)` so an untrusted storage server cannot correlate identical blocks across domains or probe content existence.
- **`ExposureTracker` (`exposure.rs`):** Tracks cumulative disclosure across three progressively stronger levels: Level 1 monotonic path counts (`MaskTree<DisclosureStats>`) with per-path caps and quasi-identifier combination suppression; Level 2 value-digest novelty filtering (deduplicating repeated disclosures of identical subtrees); and Level 3 cross-cut version differencing (`diff_region_between_cuts`), paired with quantitative three-region byte audits distinguishing carrier bytes, framing bytes, and 4 KiB chunk-rounding collateral bytes.

---

## 5. Ordered Indexes, Cold-Spine Mutation, Patricia Upward Suction, and Spatial Z-Order

### OrderedProtoMap: 16-Way Compressed Nibble-Radix Patricia Trie

`OrderedProtoMap` (`crates/protoarc-tree/src/ordered.rs`) is a persistent, copy-on-write 16-way compressed nibble-radix Patricia trie serialized directly as canonical `PA3B` blocks:

- Field 1 (`FIELD_PATH_NIBBLES = 1`): omitted if empty, otherwise `[u16_be(nibble_count), packed_nibbles...]`.
- Field 2 (`FIELD_VALUE = 2`): inline bytes (`<= 256 B`) or chunked `BytesTree` digest (`> 256 B`).
- Fields `16..=31` (`FIELD_CHILD_BASE + nibble`): 32-byte child `PA3B` `TreeHash`es in ascending nibble order `0..=15`.

`OrderedKey` encodes `u64` (big-endian), `i64` (sign-bit-flipped big-endian so `i64::MIN < 0 < i64::MAX`), and composite tuples so raw byte order equals semantic sort order.

**Why a compressed 16-way Patricia trie instead of a B-tree or balanced binary tree?** B-tree and red-black tree shapes depend on insertion history — inserting the same keys in two different orders yields two different root hashes. A compressed Patricia trie is strictly **history-independent**: any set of `(key, value)` pairs maps to one unique canonical `PA3B` DAG and root `TreeHash`, while 16-way nibble fanout keeps depth shallow (~4–6 levels for millions of keys) and preserves exact lexicographic range scans (`lower_bound`, `upper_bound`, `predecessor`, `successor`, `range`, `prefix`) and completeness proofs (`OrderedRangeProof`).

### Cold-Spine Mutation and Patricia Upward Suction

Holding a large secondary index hot in RAM defeats content-addressed cold storage. ProtoArc 0.9.2 mutates persisted `PA3B` tries directly on storage via `OrderedDelta::plan_cold_patch_with_leaf_children`, `apply_cold_into_tx`, and `commit_cold_into_tx`:

1. **Spine-only traversal:** Given `prev_root` and a batch `OrderedDelta`, the mutator loads strictly the O(|Δ| log₁₆ N) `PA3B` blocks lying along modified key paths, keeping untouched sibling subtrees cold as 32-byte hashes and preserving cold chunked `ColdBytes` values without hydrating them.
2. **Patricia upward suction on delete:** If deleting a key leaves an internal node with no local value and exactly 1 surviving child, the mutator loads that single surviving child, prepends the parent's prefix and edge nibble onto it, and replaces the parent with the merged child. This canonical upward suction guarantees that cold deletions produce the exact same root hash as an in-memory rebuild.
3. **GC-traceable leaf edges and reusable patches:** The optional `extract_leaf_children` callback lets callers (such as PaDB) attach referenced entity `TreeHash`es directly to dirty leaf `PA3B` blocks so `reclaim_unreachable` traces every live entity from one root hash (keeping `PublishedManifest::pinned_roots` at O(1)). The output `ColdOrderedPatch` holds pre-encoded dirty blocks and is planned once on a leader and staged verbatim into every follower's `WriteTransaction`.

### Zero-Copy Streaming PA3B Parser, OrderedBucketCache, and Native Acceleration

- **Zero-copy streaming decode (`decode_cold_pa3b_bucket`):** Parses `PA3B` blocks straight into compact nibble/child arrays with zero `BTreeMap` allocation, validating strictly ascending field tags, zero unknown fields, and exact EOF, and slicing inline values zero-copy via `Bytes::slice_ref`.
- **Verification-isolated `OrderedBucketCache`:** Caches decoded `Arc<ColdBucket>` entries (default cap 4,096) alongside a `verified: bool` flag so trusted (`verify_hash = false`) reads can never satisfy an untrusted (`verify_hash = true`) caller without cryptographic digest verification.
- **Native B-tree / LSM acceleration (`SnapshotOrderedView`):** When opening a snapshot over Redb, SQLite, or Fjall, `SnapshotOrderedView` compares `provider.ordered_index_root(index_name)` against the requested canonical `PA3B` `TreeHash`. On an exact match, range and point queries execute directly against the engine's native B-tree or LSM (`OrderedReader`); on mismatch or historical snapshots, it falls back transparently to `ColdOrderedView`.

### Split-Invariant Cold Patricia Folding (fold_cold_roots)

In a sharded database, splitting or merging a tablet ordinarily changes the global Merkle root even though the logical key-value map did not change. `fold_cold_roots` (`crates/protoarc-tree/src/ordered.rs`) folds `S` disjoint key-range split roots into one canonical `PA3B` root bit-for-bit identical to a single unsplit `OrderedProtoMap`:

- Untouched subtrees inside each split stay cold (`ColdFoldNode::Cold`), so folding reads only each split's root and any shared top prefix spine — never scanning row data.
- The newly created top-spine overlay blocks are returned alongside `FoldedBlockReader`, allowing `prove_cold_range` and `prove_cold_morton_box` to construct offline-verifiable proofs directly over the folded multi-split root.

### Spatial Z-Order: Morton Interleaving and Exact 256-Bit Gap-Prioritized Partitioning

`crates/protoarc-tree/src/morton.rs` supports 1D–4D 64-bit spatial indexing over any `OrderedMapView` (`SpatialIndexView<D>`):

- **Encoding (`morton_encode<const D>`):** MSB-first bit interleaving across `D` 64-bit coordinates (`8 * D` bytes), optionally suffixed with a big-endian `u64` tie-breaker (`OrderedKey::from_morton_with_tie`) for duplicate coordinates and `morton_signed_coord` sign-bit flipping for signed axes.
- **Bounding-box decomposition (`MortonBox<D>::decompose_ranges(max_ranges)`):** A 2D–4D axis-aligned box maps to a set of contiguous Z-order intervals separated by out-of-box jumps. Rather than using classic BigMin/LitMax cursor stepping (which either forces many tiny range probes or unbounded false positives), ProtoArc uses **exact gap-prioritized binary partitioning**:
  1. Start with the full query box `[lo, hi]` in a max-heap (`BinaryHeap<SubBox<D>>`).
  2. Score each sub-box by its **exact 256-bit `U256` wasted Z-code count**: `waste = (z_hi - z_lo) - (volume - 1)`, tie-broken by lower `z_lo`.
  3. While `heap.len() < max_ranges` and the top sub-box has `waste > 0`, pop the highest-waste sub-box and split it along the single highest differing coordinate bit (`split_highest_z_bit()`), which is guaranteed to cut right across the largest internal Z-curve jump.
  4. Sort the resulting sub-boxes by `z_lo` and coalesce touching intervals (`prev_hi + 1 == next_lo`).

**Why exact `U256` waste splitting?** A 4D 64-bit Morton code spans 256 bits (`[0, 2^256)`), overflowing `u64` and `u128`. Exact `U256` arithmetic guarantees zero overflow across all 1D–4D inputs, lets callers dial the exact tradeoff between range-query fanout (`max_ranges`) and false-positive scan overhead, and is 100% deterministic so offline `verify_morton_box_proof` re-derives the identical Z-ranges without transmitting range bounds in the proof.

---

## 6. Demand-Driven Computation and Logarithmic Caching

### FunctorDemand Poset and OrderedIndexCatalog

Secondary indexes, materialized views, and serialized wire representations are all instances of the same pattern: derived computations that depend on a `RegionMask` of a base `ProtoArc`.

- **`FunctorDemand` (`crates/protoarc-tree/src/functor.rs`):** Maintains a `MaskTree<ZSet<DerivationId>>` recording active ref-counted demand over regions. `register` and `release` return exact `0 -> 1` (newly demanded) and `1 -> 0` (no longer demanded) delta `RegionMask`s.
- **Logarithmic invalidation (`affected_derivations(write_mask)`):** Intersects the demand trie with `write_mask` via `mobius_restrict` and extracts positive `DerivationId` supports in O(log N + k), avoiding O(M²) pairwise scans across registered consumers.
- **`OrderedIndexCatalog` (`crates/protoarc-tree/src/ordered.rs`):** Binds `FunctorDemand` to cold-spine `OrderedDelta` commits and native `OrderedWriter` mirrors. When a write touches only fields disjoint from an index's region mask, the `u128` `RegionMask::is_disjoint` fast path short-circuits in ~6 ns with zero storage I/O.

### DerivedCache: Split BTreeMap LRU, Separate Pinned Accounting, and Volatile Promotion

`DerivedCache` (`crates/protoarc-tree/src/functor.rs`) provides a single demand-driven memoization engine for projected views, serialized wire/JSON encodings (`DerivationId::for_rep`, `for_proto_wire_exact`, `for_schema_encoding`), and folds:

1. **O(log N) split LRU eviction:** Unpinned content-addressed entries and volatile pointer-keyed entries live in separate ordered indexes (`unpinned_region_lru: BTreeMap<u64, (TreeHash, DerivationId)>` and `volatile_lru: BTreeMap<u64, (usize, DerivationId)>`). Evicting the least recently used entry takes O(log N) and never scans pinned entries.
2. **O(d) Cut pinning and separate budget accounting (`CacheBudgetScope`):** A secondary `root_index: HashMap<TreeHash, Vec<DerivationId>>` makes `pin_cut` and `release_cut` O(d) in the number of derivations pinned on that root rather than O(N) over the table. Under the default `CacheBudgetScope::UnpinnedOnly`, pinned entries are tracked separately (`pinned_entries`, `pinned_bytes_resident`) so guaranteed Cut retention never starves unpinned LRU capacity or triggers spurious `oversize_skips`.
3. **Zero-allocation bounded dead-`Weak` probing:** Volatile entries hold a `Weak<ProtoNode>`. Before evicting live entries under pressure, `sweep_dead_volatile_bounded` probes at most `DerivedCachePolicy::dead_sweep_probe` entries (default `DEFAULT_DEAD_SWEEP_PROBE = 16`, configurable `0..=usize::MAX`) starting from a rolling `volatile_sweep_cursor` using a 32-entry stack batch (`PROBE_STACK_BATCH = 32`). This turns worst-case O(V) full-table dead scans into O(min(probe, V) log V) — sustaining ~534–592 ns/op across 1 million churn operations at a 250k resident cap.
4. **Volatile-to-content-addressed promotion (`memoize_for_arc`):** Unhashed hot `ProtoArc`s are cached immediately by `(Arc::as_ptr, DerivationId)` without forcing eager hashing. As soon as `arc.cached_tree_hash()` becomes populated, lookups transparently promote the entry to `(TreeHash, DerivationId)` so structurally equal speculative branches reuse the cached value without recomputing it.
5. **Singleflight coalescing:** Concurrent misses for the same `(key, DerivationId)` attach to one `InFlightSlot` (`Mutex` + `Condvar`) protected by a panic-safe RAII `InFlightGuard` so only one worker computes the derivation.

### WatchSet and Deterministic Sharded Caching

- **`WatchSet` (`watch.rs`):** Backed by `MaskTree<ZSet<WatchId>>`. `match_diff` queries `collect_intersecting` per edit; `match_transition` short-circuits pointer-equal or hash-equal subtrees in O(1) and fires conservatively on unhydrated cold paths.
- **`NodeCache` / `CachedBlockStore` (`cache.rs`):** Uses 16 deterministic shards (`DEFAULT_CACHE_SHARDS = 16`) keyed directly from the first 8 digest bytes (`ShardKey`) rather than randomized `HashMap` seeds, ensuring deterministic cache eviction under simulation and replay.

---

## 7. Storage Engines, Protected Slabs, Arena Reclamation, and Fail-Closed Verification

### CasArena: Generation-Qualified Speculative Slabs and EpochScope

During speculative branching (for example, evaluating hundreds of candidate forks where only one commits), writing directly to durable storage wastes I/O and triggers expensive GC cycles. `CasArena` (`crates/protoarc-tree/src/arena.rs`, `#![forbid(unsafe_code)]`) stages speculative blocks in pluggable 4 MiB slabs (`CasSlabBacking` / `VecSlabBacking`):

- **ABA-free handles:** Every slot handle carries `SlotId { index: u32, generation: u32 }`, so stale handles cannot alias recycled slots.
- **Unified `ref_count` cascade:** Fork holds, staged holds, promotion holds, and live parent-slot references share one counter. When a count drops to zero, an iterative worklist (`release_slots`) cascades releases without risking stack overflow and recycles entire slabs once `live_slots == 0`.
- **Atomic bottom-up installation (`ForkWriteGuard`):** Inserts children before parents and rolls back automatically on `BudgetExceeded` or `MissingColdChild`.
- **Zero-copy `PromotionPin` and O(slabs) `EpochScope`:** Winning branches stream zero-copy `BorrowedBlock` slices straight from arena slabs into any durable `WriteTransaction`, while `EpochScope::drop_epoch` reclaims an entire speculative round in O(slabs) time (refusing `EpochBusy` while any `PromotionPin` remains live).

### MmapProtectedSlab and ProtectedSlabProvider

`MmapProtectedSlab` (`crates/protoarc-tree/src/protected_slab.rs`, `protected_slab_provider.rs`) turns content-addressed blocks into OS-enforced immutable memory:

- **Kernel-enforced `PROT_READ`:** Chunks below `large_chunk_threshold` (`min(small_cap / 4, 64 KiB).max(page_size)`) pack 8-byte aligned into an active `MmapMut` slab (default 1 MiB); larger chunks get dedicated page-aligned slabs. On seal:
  - Under `SlabBacking::File` (default, OS page-cache evictable), the slab is unmapped, page-truncated, marked `0444`, `sync_all`'d, reopened `O_RDONLY`, and mapped `PROT_READ`.
  - Under `SlabBacking::Memfd` (Linux), the slab is persisted to `.bin`, sealed with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, reopened `O_RDONLY` through `/proc/self/fd/<fd>`, and mapped `PROT_READ` — the kernel refuses even `mprotect(PROT_WRITE)`.
- **Zero-copy `Bytes` reads:** Reads return `Bytes::from_owner(FrozenLeaf)` holding an `Arc<SlabPin>`, delivering raw bytes straight from the page cache with zero memcpy while keeping the mapping alive until the caller drops `Bytes`.
- **Zero-heap `PASG` v2 global index:** `global.idx` is a `PROT_READ` mmapped sorted table of 56-byte entries fronted by an adaptive prefix directory (`choose_prefix_bits`, up to 20 bits) that narrows lookup to roughly 32–64 entries (~1 page) for a tiny binary search, overlaid by an in-memory `delta` map merged every `DELTA_MERGE_THRESHOLD = 65_536` writes.
- **Single-fsync durability and online compaction:** `SyncMode::Synced` appends small chunks plus a `PMWD` incremental metadata delta frame to `active.wal` (`PAWL` magic) in a single `sync_all`, checkpointing to `PASG` + `manifests.bin` (`PAMF`) every 1,024 transactions. `compact_slabs` retires index entries first and defers unlinking old slab files until every outstanding `Arc<SlabPin>` read guard drops.

### MemProvider HAMT, ShardedBlockStore, and Disk Providers

- **Persistent 16-way HAMT (`MemProvider`, `persistent.rs`):** `blocks`, `edges`, and `manifests` are backed by an unhashed 16-way HAMT (`PersistentMap<K, V>`, 4 bits/level, `WIDTH = 16`). Opening a `SnapshotView` or calling `branch_head()` is an O(1) root pointer clone, eliminating O(N) manifest copies on `SyncMode::Synced`.
- **`ShardedBlockStore` and `SharedBlockPool` (`store.rs`, `provider.rs`):** Shards across 64 buckets (`DEFAULT_SHARD_COUNT = 64`) by the top 2 digest bytes (`u16::from_be_bytes([b[0], b[1]])`, power-of-2 bitmask fast path) and batches `get_many` / `put_many` / `contains_many` per shard to reduce lock contention. `SharedBlockPool` lets parallel `MemProvider` branches deduplicate physical `Bytes` buffers while keeping manifests and GC isolated.
- **Redb, SQLite, and Fjall providers (`crates/protoarc-store-{redb,sqlite,fjall}`):** All three are `#![forbid(unsafe_code)]`, implement a uniform 6-table schema (`META`, `BLOCKS`, `MANIFESTS`, `EDGES`, `ORDERED_IDX`, `ORDERED_ROOTS`) with 33-byte `[alg_id, digest[32]]` keys and `4B_be_len || index_name || key` ordered index keys, and expose native `OrderedReader` / `OrderedWriter` acceleration.

### Manifests, Closed-Index GC, Fail-Closed Closure Verification, and Remote Singleflight

- **Crash-safe holds (`PublishedManifest`, `PAM1`):** Every manifest anchors both `pinned_roots` (committed Cuts) and `delivery_roots` (uncommitted outbox or 2PC prepare holds). `StorageProvider::reclaim_unreachable` traces the complete downward-closed reachability graph from all manifests, live `SnapshotView` holds, and `extra_retained_roots` — combining self-describing `PA3*`/`PH3*` block edges (`extract_protoarc_children`) with explicit `EDGES` rows — and deletes only unreachable blocks atomically.
- **Fail-closed structural closure verification (`verify_protoarc_block`, `verify_closure`):** Validates every block in a DAG closure in one pass: 4-byte v3/v3.1 magic, redaction mode consistency, `ExpectedBlockKind` parent-to-child edge typing (rejecting `Bytes`/`String` chunk confusion, `MapRoot`/`CollectionRoot` confusion, `Message`/`Bucket` confusion, v2 blocks, malformed bodies, and opaque blobs), cryptographic digest, shared-node kind narrowing, and `PH3H` hidden chunk markers.
- **Streaming transfer (`transfer.rs`) and remote CAS (`RemoteBlockStore`):** `transfer_closure` moves closures between providers in bounded-memory batches with `dst.contains_many` deduplication and atomic manifest publication on the final commit. `RemoteBlockStore` pairs a local `ShardedBlockStore` cache with per-hash `Condvar` singleflight coalescing, fail-closed digest verification on every fetch, batched `POST /blocks/batch`, and streaming `GET /closures/{alg}/{hex}`.

### Formal Verification

ProtoArc backs its concurrency and disclosure invariants with machine-checked models:

- **Six TLC-checked TLA+ models (`proofs/tla/`):** `ProtoArcCasArena`, `ProtoArcStorageLifecycle`, `ProtoArcSealedWalPasg`, `ProtoArcOrderedIndex`, `ProtoArcMemoryBranch`, and `ProtoArcRegionSingleflight` — 19.57 million distinct positive states plus 18 bug-injection negative controls confirming every safety invariant actually catches injected faults.
- **Zero-sorry Lean 4 proofs (`proofs/ProtoArcDisclosure.lean`):** Machine-checked theorems for mask non-interference (`med_mask_non_interference`), disclosure homomorphism (`P(S + Δ) = P(S) + Δ_P`), and `Radix16V1` path binding (`qualified_radix16_disclosure_qed`).

---

## 8. Wire Codecs, ProtoJSON, MultiRep, Composable Views, and ArcStar

### CompiledSchema, One-Pass Rooting, and Six Encoding Schemes

- **`CompiledSchema` (`crates/protoarc-wire/src/compiled_schema.rs`):** Flattens transitive `MessageDescriptor` graphs into O(1) slice-indexed `fast_fields` for field numbers `<= 1024` plus a `BTreeMap` overflow table, fingerprinted by SHA-256 (`protoarc:compiled_schema:v1`). `from_wire_compiled` and `to_wire_compiled` eliminate per-field descriptor lookups while guaranteeing bit-identical `TreeHash`es.
- **One-pass wire rooter (`wire.rs`):** `root_from_wire` and `roots_from_wire` hash Protobuf wire bytes across multiple algorithms in a single scan without constructing an intermediate `ProtoNode` tree.
- **Encoding schemes (`scheme.rs`, `json.rs`):** `ExactScheme` (full wire fidelity including unknown fields), `CanonicalScheme` (deterministic strict wire rejecting unknown fields), `DeclaredScheme` (deterministic normal form matching `buffa`/`prost` declared packing), `CosmosAdr027Scheme` (Cosmos deterministic wire), `ImplementationScheme` (SemVer-pinned encoder profile), and `JsonScheme` (canonical RFC 8259 ProtoJSON).

### Strict ProtoJSON and Exact i128 Decimal Canonicalization

`crates/protoarc-wire/src/json.rs` ships a zero-dependency RFC 8259 span-preserving parser (`MAX_JSON_DEPTH = 64`) rejecting duplicate keys (including snake_case / lowerCamelCase aliases), trailing commas, leading zeros, unescaped control bytes, and invalid UTF-16 surrogates.

For schemaless JSON-in-Proto (`stdarc.json.Value`), `canonicalize_json_number` uses exact `i128` scale arithmetic with zero `f64` rounding (`-0.0` and `0e99` normalize to `"0"`, `1.00` and `10e-1` normalize to `"1"`, integers like `9007199254740993` keep every digit, and checked arithmetic prevents adversarial exponent overflow panics). All semantically equivalent JSON documents therefore map to one canonical `TreeHash`.

### Storage-Realizable Bipartite MultiRep (RepArena and PARM)

Applications frequently need multiple physical spellings of the same logical value (original RPC JSON, canonical ProtoJSON, protobuf wire bytes, C ABI structs) without losing deduplication or copy-on-write speed. `RepArena` (`crates/protoarc-tree/src/multirep.rs`) models this as a persistent bipartite graph:

```text
Canonical identity:      CrepId = (CrepKind(schema_fingerprint), TreeHash)
Representation identity: MrepId = (RepId(encoding + params), block_hash = SHA-256("PARM" || payload))
Witness edge:            CrepId  <-->  MrepId
```

- **Zero-copy `PARM` framing:** Buffers are deduplicated under a read lock before framing; misses frame with 4-byte `PARM` magic so blocks pass `VerifyMode::FullScan` without colliding with `PA3*`/`PH3*`, and reads return zero-copy `Bytes::slice(4..)`.
- **O(Δ log₁₆ N) incremental persistence:** Bidirectional links live in an `OrderedProtoMap` (`DIR_CREP_TO_MREP = 0x01`, `DIR_MREP_TO_CREP = 0x02`) accelerated in RAM by an O(1) `fast_fwd` cache and `block_refcounts` (O(log N) unlinking). A companion 16-way `MrepPinTree` stores `NodeRef::Cold(block_hash)` leaves so `PublishedManifest` stays constant size (`[index_root, pin_tree_root]`) while `reclaim_unreachable` pins every live `PARM` buffer and `RepArena::stage_into_tx` commits atomically inside any caller Cut transaction.
- **Verbatim JSON splicing (`MultiRepArc`):** `RepNodeBuilder` builds shadow representation trees in O(N log N) and freezes once in O(1), avoiding quadratic `BTreeMap` cloning. `fork_multirep` invalidates only modified ancestor paths (and shifts repeated indices accurately on `EditOp::Remove`), allowing `to_json_multirep` to splice untouched nested JSON subtrees verbatim under matching `(CrepKind, JsonRepParams)` without re-encoding.

### Composable Byte-Region Tracing (protoarc-view) and Multi-ABI Lowering (ArcStar)

- **`protoarc-view`:** Every decoder (`http`, `json`, `form`, `base64`, `rlp`, `ssz`, `celestia`) reads through a `Traced` `Bytes` source (`InTree`, lazy `ColdInTree`, `Radix16V1`-backed `Pages`, or `Derived` piece transforms such as Base64 3:4 blocks or HTTP chunked framing) and emits a `View` recording exact `ByteRegion` spans: `carrier` (value bits), `read` (carrier + framing/length/delimiter bits), `shape` (presence-deciding bits), and `rest` (whitespace/padding). Edits via `put_patch_hydrating` lower back into minimal `PFD2` `PatchTree` byte overwrites and re-verify single-field isolation.
- **`protoarc-arcstar`, `protoarc-layout`, `protoarc-der`, `protoarc-stdarc`:** Compile descriptor-driven binary layouts across heterogeneous ABIs (`x86_64`, `be32`, `network_be`, `packed_le`, explicit bit offsets, 32-bit `bit_unit` fields, strict zero-padding or `ignore_padding` for live C memory), drive Wireshark-style layered packet dissection (`dissect_layers`, up to 16 layers with `routing_because` provenance into HTTP/JSON), and parse strict X.690 ASN.1 DER (`DerScheme::from_defaults`, sorted `SET OF`, discriminator-selected `Holds`). Distinct foreign encodings of the same logical message hash to one canonical `TreeHash` with zero extra blocks.
- **`protoarc-codegen`:** Descriptor-driven 3-tier Rust compiler (zero proc-macros, zero runtime reflection): `Flat` (direct `buffa` structs), `Persistent` (zero-hash CoW using `PersistentMap`/`PersistentVec`), and `Merkle` (direct `ProtoNode` / `MerkleMap` incremental patching preserving unchanged `Arc`s and chunk digests without wire round-trips).

---

## 9. Zero-Serde zkVM and WebAssembly Transition Proofs

### Sparse Radix16V1 and Batch State Transitions

In a zkVM (Jolt, Magnetar, RISC Zero) or a browser WebAssembly sandbox, deserializing an entire database or pulling in `serde`/`buffa` balloons guest code size and cycle counts. `protoarc-rule` verifies state and index transitions directly over canonical wire bytes:

- **`verify_and_update_radix16_v1` (`crates/protoarc-rule/src/proof.rs`):** Evaluates one `KeyedMapUpdateWitness` in O(log₁₆ N) hashes across SHA-256, BLAKE3, or Keccak-256 while enforcing canonical `SingleLeaf` upward collapse through empty-sibling ancestors (`KeyedMapSiblingProof`).
- **`verify_and_update_batch_tree`:** Walks a recursive `WitnessNode` (`Leaf`, `Descend`, `Repeated`, `Map`, `MapCollection`) computing both `old_root` and `new_root` in one pass and failing closed if `old_root` disagrees.
- **`verify_cut_transition_wire_with_rule::<H, _>` (`cut_index.rs`, `proof_codec.rs`):** Pure `#![no_std] + alloc` verifier decoding canonical `proto/protoarc/proof.proto` bytes (`CutTransitionWitness`), checking monotonic `cut_sequence + 1` and invariant `schema_digest`, verifying state (`S0 -> S1`) and derived-index (`I0 -> I1`) updates plus all pre/post read and absence proofs, running the caller's deterministic transition predicate, and emitting a canonical `CutTransitionJournal`.
- **`protoarc-wasm`:** Depends exclusively on `protoarc-rule` and exports 13 C-ABI WebAssembly entrypoints (430.7 KiB raw / 113.6 KiB gzipped under `wasm-release`).

### CommittedDerivedIndex and 16–32 Byte Windowed Washout Proofs

Declarative field option `protoarc.derived_index` (`50403`) maintains three incremental index families inside a `Radix16V1 { threshold: 0 }` `MerkleMap` directory (`crates/protoarc-tree/src/derived_index.rs`):

1. **`CumulativeCount`:** Prunes zero-count keys strictly so absent concepts prove cleanly in O(log₁₆ C) via `MapFieldAbsenceProof`.
2. **`WindowedIntervalSet`:** Keeps a multiset `raw_intervals: BTreeMap<(u64, u64), u64>` so deletions un-coalesce overlapping intervals accurately without rescanning the source table, while committing sorted disjoint `(lo: u64 LE, hi: u64 LE)` pairs into `intervals_packed`.
3. **`ConceptGroupRollup`:** Tracks `(count, min_ordinal, max_ordinal)` per group.

**16–32 byte `CutWindowedWashoutProof`:** Proving that a query interval `[window_start, window_end]` does not overlap an entity's timestamp history uses either `ConceptAbsent`, inline binary search (`<= 256 B`), or — for arbitrarily long chunked histories — `DisjointIntervalRange`, which opens strictly 16 bytes (first interval after window or last interval before window) or 32 bytes (the single adjacent bracketing pair `hi_i < window_start` and `lo_{i+1} > window_end`) via `FieldByteRangeProof`, revealing zero other timestamps.

---

## 10. Distributed Locality: Hard Disclosure Planes and Soft Spatial Splits

`examples/padb/` demonstrates why distributed ProtoArc systems separate **hard locality** from **soft locality**:

- **Hard locality (mandatory, fail-closed):** Driven by `UseClassSieve` (`public`, `eu_residency`, `enclave_notes`). Each hard domain owns disjoint physical `StorageProvider`s, replica zones, deduplication scopes, domain-scoped AEAD keys (`EncryptedBlockStore`, with per-snapshot `OrderedBucketCache` isolation so no caller bypasses `ClassEpochKey` verification), and crypto-shredding boundaries. `validate_no_mixed_plane_inline` refuses mixed-plane blocks fail-closed, cross-domain references carry only digests or `SaltedRecordTree` commitments, and unauthorized reads return `WithheldStub` with zero I/O to restricted stores.
- **Soft locality (advisory, performance-oriented):** Inside each hard domain, records key on 24-byte 2D Morton keys (`(x, y, record_id)`), cluster into 4x4 spatial tile shard buckets via `LocalityHint::key_prefix`, split along nibble-aligned median boundaries matching the 16-way `PA3B` quadtree, and serve bounded-stale snapshots from same-zone followers with zero leader RPCs.
- **Transactions without global roots:** Single-split writes commit in 1 round with zero 2PC and zero global roots. Multi-split and cross-plane transactions run 2PC with TrueTime `SimClock` commit-wait (`wait_until_after(commit_ts)`), safe-time fences (`t_safe = min(t_consensus_safe, t_prepared_min - 1)`), and crash-GC protection via `PublishedManifest::delivery_roots`. Verifiable `Entity`, `Split`, `Domain` (via `fold_cold_roots`), and `Global` roots are minted lazily on read snapshots without blocking writers.
- **Deterministic simulation (`protoarc-sim`):** Uses a seeded `SplitMix64` PRNG (`--seed N`) and drop-check `CanaryGuard`s so randomized fork, proof, cache, and storage sequences reproduce deterministically.

---

## 11. Design Tradeoffs Quick Reference

| Choice in ProtoArc | Common Alternative | Why ProtoArc Chose It |
|---|---|---|
| 4-ary byte/list chunk trees (4 KiB leaves) | Binary Merkle tree or 16-ary tree | Halves height vs. binary while keeping `ByteRangeProof` siblings compact (<= 96 B/level vs. 480 B for 16-ary) |
| 16-way compressed nibble-radix Patricia trie (`PA3B`) | B-tree or sparse binary Merkle trie | Strictly history-independent roots (unlike B-trees) with shallow depth (~4–6 levels) and direct lexicographic scans |
| Fixed SHA-256 map routing for all hashers (`Radix16V1`) | Algorithm-specific routing per trie | One physical `Arc<MapTree>` topology serves SHA-256, BLAKE3, and Keccak-256 commitments simultaneously |
| Signed Möbius weights + `u128` bitmask (`RegionMask`) | Schema-expanded field bitsets | Closed under difference and complement over open/unknown collections without a schema, with ~1 ns fast path for fields 1..=128 |
| Prefix-trie + Kahn min-heap diff normalizer | Pairwise conflict DAG | O(E log E + E · depth) instead of O(E²) while keeping canonical `FieldDiff` order invariant to edit sequence |
| Exact `U256` waste max-heap (`MortonBox`) | BigMin/LitMax range stepping | Overflow-free across 1D–4D 64-bit coordinates, respects explicit `max_ranges` budgets, and guarantees deterministic prover/verifier range parity |
| Split `BTreeMap` LRU + bounded dead-weak probe (`DerivedCache`) | Single LRU or full-table weak sweep | O(log N) eviction and O(d) Cut pinning without letting pinned Cuts starve unpinned budgets or stalling on dead `Weak` scans |
| `O_RDONLY` / `memfd` `PROT_READ` slabs + `Bytes::from_owner` | Mutex-guarded `Vec<u8>` pools or mutable mmap | OS-enforced immutability plus zero-copy reads directly from page cache without copying buffers |
| Hand-written `#![no_std]` `proof_codec` in `protoarc-rule` | `serde` + `postcard` or `prost`/`buffa` | Minimal TCB and cycle/size footprint in zkVMs and WebAssembly (113.6 KiB gzipped) while matching `proof.proto` byte-for-byte |
| Separate hard disclosure planes vs. soft spatial hints | Single unified sharding policy | Security/residency boundaries must fail closed with disjoint dedup and shredding, while spatial clustering must stay advisory and split-invariant |
