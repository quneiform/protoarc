# ProtoArc 0.9 Developer Guide

ProtoArc 0.9 (0.9.0, 0.9.1, and 0.9.2) focuses on adoption ergonomics, zero-copy storage and representation reuse, wire-standard proof and Cut-transition interchange, cold-spine ordered indexing, demand-driven caching, and fail-closed structural verification:

- **0.9.0:** Zero-copy `bytes::Bytes` block buffers, unified configurable `ShardedBlockStore` / `SharedBlockPool`, canonical `proof.proto` wire format and lightweight WebAssembly verifier (protoarc-wasm), curated `protoarc::prelude`, one-call `protoarc_codegen::Build`, zero-wire `ProtoNodeReflectExt`, streaming `RemoteBlockStore` / `HttpCasTransport`, and ArcStar short `arc.*` annotations, layout patching, and layered packet dissection.
- **0.9.1:** Bundled standard ArcStar descriptor library (`stdarc/` and protoarc-stdarc), strict RFC 8259 typed ProtoJSON with standard well-known types, schemaless canonical JSON-in-Proto (`stdarc.json.Value`), mask-aware Draft 2020-12 JSON Schema with `.proto` source comments, storage-backed incremental bipartite MultiRep (`RepArena`, `MultiRepArc`), and a pure-ProtoArc MCP server example.
- **0.9.2:** Cold-spine PA3B ordered mutations (`OrderedDelta::{apply_cold_into_tx, commit_cold_into_tx, plan_cold_patch*}`), verification-isolated `OrderedBucketCache`, split-invariant `fold_cold_roots` and cold proofs, demand-driven `OrderedIndexCatalog`, persistent HAMT manifests on `MemProvider`, explicit `IndexingProfile` presets with opt-in multi-hash and lazy secondary `DerivedCache` indexes (`DerivedCachePolicy`, `CacheBudgetScope`, configurable `dead_sweep_probe`, zero-hashing volatile `memoize_for_arc`, `RepId::ProtoWireExact`), linear `RegionMask::from_paths` and batch `HydrationDemand::{apply_path_deltas, apply_region_delta}`, zero-clone proof walks, scoped `EncryptedBlockStore`, one-call fail-closed `verify_protoarc_block` and `verify_closure*`, zero-serde `CutTransitionWitness` for zkVMs and WebAssembly, [CORE-ALGORITHMS.md](../CORE-ALGORITHMS.md), the [Interactive ProtoArc Tour](protoarc-tour.html), and runnable [examples/padb](../examples/padb/README.md) and [examples/zk-transition](../examples/zk-transition/README.md) examples.

---

## 1. Curated Prelude, Build Helper, and Direct Reflection

Everyday imports are consolidated under `protoarc::prelude` so callers no longer have to reach across separate subcrates for trees, diffs, proofs, storage, and wire decoding:

```rust
use protoarc::prelude::*;
```

In `build.rs`, `protoarc_codegen::Build` (behind the optional `build` feature on protoarc-codegen) bundles vendored `protoc`, buffa-build, and ProtoArc's built-in `protoarc/*.proto` includes into one builder call:

```rust
protoarc_codegen::Build::new()
    .includes(["proto"])
    .protos(["my_app.proto"])
    .descriptor_set_name("my_app.fds")
    .include_source_info(true)
    .compile_descriptor_set()?;
```

For full Buffa and ProtoArc wrapper generation, call `.compile_all()?` (or `.compile_flat()?` / `.compile_buffa_only()?`) instead of `.compile_descriptor_set()?`.

For dynamic reflection without binary wire round-trips, `ProtoNodeReflectExt` in protoarc-wire (`proto_node_to_dynamic`, `dynamic_to_proto_node`, and `active_oneof_field`) converts hot `ProtoNode` / `ProtoArc` trees directly to and from `DynamicMessage` across nested messages, real oneofs, maps (including Radix-16 Merkle maps), repeated fields, and unknown fields. See [Protobuf Compatibility and Wire Interop](protobuf-compatibility.md) for the full compatibility matrix and prost interop recipe.

---

## 2. Zero-Copy Block Buffers, Configurable Pools, and Streaming Remote CAS

- **Zero-copy `bytes::Bytes` blocks.** `BlockStore` and `BlockReader` return `bytes::Bytes` rather than `Arc<[u8]>`. `MmapProtectedSlab`, `ProtectedSlabProvider`, and `FjallProvider` hand back zero-copy slices backed directly by sealed mmap leaves and LSM user values via `Bytes::from_owner` with zero memcpy while keeping underlying storage pinned.
- **Unified configurable sharded pool.** `SharedBlockPool` is backed directly by `ShardedBlockStore<MemStore>` with configurable shard counts (default 64 via `DEFAULT_SHARD_COUNT`): use `SharedBlockPool::with_shards(n)` or `MemProvider::new_pooled_with_shards(n)`.
- **Streaming remote cold-block transport.** `RemoteBlockStore` wraps a local sharded cache in front of any `RemoteBlockTransport` (including the zero-dependency HTTP/1.1 `HttpCasTransport` supporting both `Content-Length` and chunked transfer encoding). Every fetched block is verified fail-closed against its expected digest, concurrent fetches for the same hash coalesce through singleflight, `get_many` batches cold reads, and `prefetch_closure` streams reachable block closures.

---

## 3. Canonical Proof Wire Format and WebAssembly Verification

[proto/protoarc/proof.proto](../proto/protoarc/proof.proto) defines a deterministic edition 2023 Protobuf wire layout for all ProtoArc proof and transition witness types (`FieldProof`, `ByteRangeProof`, `FieldByteRangeProof`, `CollectionProof`, `KeyedMapInclusionProof`, `KeyedMapAbsenceProof`, `KeyedMapUpdateWitness`, `MapFieldAbsenceProof`, `WitnessNode`, `CutCommitment`, `CutWindowedWashoutProof`, `CutTransitionWitness`, `CutTransitionJournal`, and versioned `ProofEnvelope`).

- **No-std codec in protoarc-rule.** `protoarc_rule::proof_codec` encodes and decodes every proof and witness type with zero Buffa or I/O dependencies, preserving exact IEEE-754 float/double bits and matching Buffa-generated protobuf wire bytes identically.
- **Lightweight WebAssembly verifier.** [crates/protoarc-wasm/README.md](../crates/protoarc-wasm/README.md) compiles strictly against protoarc-rule to 430.7 KiB raw (113.6 KiB gzipped in 0.9.2 including sparse Cut transition verifiers) under `--profile wasm-release`, exposing both a safe Rust `verify_*_wire` API and 13 C-ABI exports for browsers and edge workers.

---

## 4. Standard ArcStar Library and Layered Packet Dissection

ProtoArc 0.9 adds concise `arc.*` field and message shorthands (extensions 50880–50891 and 50894–50896 in [proto/protoarc/arc.proto](../proto/protoarc/arc.proto)), Wireshark-style dissection metadata (extensions 50873 and 50874 in [proto/protoarc/arcstar_dissect.proto](../proto/protoarc/arcstar_dissect.proto)), native 32-bit/64-bit scalar defaults, `Abi.ignore_padding`, layout encoding and patching (`to_layout`, `patch_layout`, `patch_field`), and layered packet dissection (`dissect_layers`, `PacketDissection::patch_field_by_filter`).

Reusable protocol, C ABI, X.509 DER, and canonical JSON-in-Proto schemas live in [stdarc/](../stdarc/README.md) and are compiled into protoarc-stdarc (`protoarc::stdarc` behind the `stdarc` feature):

- **Network headers (`stdarc/net/`):** Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, TLS (record, handshake, and RFC 6520 heartbeat headers), UDP, and DNS with next-layer dispatch chains.
- **C FFI structs (`stdarc/cffi/`):** POSIX `Timespec`, `Timeval`, `SockaddrIn`, `Elf64Ident`, `Elf64Ehdr`, and `ProcessControlBlock`.
- **X.509 DER (`stdarc/x509/`):** `Certificate`, `TbsCertificate`, `AlgorithmIdentifier`, `Name`, `Validity`, and `Extension`.
- **Canonical JSON-in-Proto (`stdarc/json/json.proto`):** `stdarc.json.Value`, `Array`, and `Object`.

See [examples/arcstar/README.md](../examples/arcstar/README.md) for four runnable foreign-struct sharing walkthroughs.

---

## 5. Strict ProtoJSON, Schemaless JSON-in-Proto, and JSON Schema

`protoarc-wire::json` provides zero-dependency strict RFC 8259 JSON parsing and encoding with two distinct canonical identity classes:

1. **Schema-typed ProtoJSON (`from_json`, `to_json`, `JsonScheme`).** Produces the exact same canonical tree hash as `CanonicalScheme` binary protobuf wire across camelCase and snake_case field names, 64-bit integer strings, enums, real oneofs, strict RFC 4648 base64 bytes, maps, and standard well-known types (`Value`, `Struct`, `ListValue`, `Empty`, `Timestamp`, `Duration`, `FieldMask`, scalar wrappers, and descriptor-pool `Any`). Cold or redacted nodes fail closed with `JsonError::ColdNode` or `JsonError::RedactedStub`.
2. **Schemaless canonical JSON-in-Proto (`from_json_value_crep`, `to_json_value_crep`).** Encodes arbitrary JSON documents into `stdarc.json.Value` with exact decimal canonicalization (`canonicalize_json_number`, overflow-safe via 128-bit arithmetic) and sorted map keys so every semantically equivalent JSON document produces one canonical tree hash and wire encoding without IEEE-754 precision loss.

`protoarc-wire::json_schema` derives Draft 2020-12 JSON Schemas directly from compiled descriptors (`message_to_json_schema`, `message_to_json_schema_with_fds`):

- Handles recursive message graphs with `$defs` and `$ref` (including root `$ref: "#"`) or optional inline expansion (`inline_refs`).
- Supports explicit `required_fields` overrides for edition 2023 messages where scalar presence defaults to explicit.
- Accepts an optional `ProjectionMask` to filter withheld fields out of emitted schemas along disclosure-plane boundaries.
- Extracts `.proto` documentation comments via `SourceComments::from_fds_bytes` across messages, fields, enums, enum values, services, and RPC methods.

---

## 6. Storage-Backed Bipartite MultiRep

When a host receives raw JSON (such as an RPC response or tool call) alongside decoded ProtoArc state, re-serializing unchanged subtrees on every read or branch wastes CPU and discards original evidence. `protoarc-tree::multirep` models representation reuse as a bipartite witness index:

- **Canonical identity (`CrepId`):** Semantic kind (`CrepKind::ProtoMessage { full_name, schema_digest }` using `schema_fingerprint`, `CrepKind::JsonValue`, `CrepKind::OpaqueBytes`, or `CrepKind::Custom`) paired with the node's `TreeHash`. Different schemas with identical structural hashes never collide.
- **Representation identity (`RepId` + `MrepId`):** Encoding and encoding parameters (`RepId::JsonRaw`, `RepId::JsonCanonical`, `RepId::ProtoJson(JsonRepParams)`, `RepId::ProjectedJson { plane_digest, params }`, `RepId::ProtoWire`, `RepId::ProtoWireExact`, `RepId::Layout(String)`, `RepId::Der`, or `RepId::Custom(String)`) paired with a deduplicated PARM-framed physical `Bytes` buffer. One physical buffer can link to multiple canonical identities, and one canonical identity can link to multiple parameterized spellings.
- **Incremental persistence and atomic Cut commits:** Links live in an `OrderedProtoMap` (PA3B) paired with per-block reference counts and a persistent 16-way nibble-radix GC pin tree (`MrepPinTree`). `RepArena::stage_into_tx` stages only dirty blocks in O(Δ log N) inside the same `WriteTransaction` as a Cut manifest (2 constant pinned roots regardless of history size). Cold reads and `load_from_snapshot` verify PARM framing and SHA-256 block digests fail-closed.
- **Copy-on-write splicing:** `from_json_multirep` builds the `RepNode` cache in linear time via `RepNodeBuilder` (omitting raw slices whenever `ignore_unknown_fields(true)` strips unknown keys). Subsequent `fork_multirep` edits invalidate only touched paths (properly shifting repeated element caches on `EditOp::Remove`), and `to_json_multirep` splices untouched JSON subtrees verbatim through an O(1) hot forward index.

---

## 7. Pure-ProtoArc MCP Server Example

[examples/mcp-server](../examples/mcp-server/README.md) ties the 0.9.1 stack together in a runnable stdio JSON-RPC 2.0 Model Context Protocol server built with zero `serde_json` and zero `tokio`:

- Derives disclosure-filtered `tools/list` JSON Schemas directly from `mcp_notes.proto` using `message_to_json_schema_with_comments` and `SourceComments`.
- Interns incoming raw JSON tool arguments verbatim in a storage-backed `RepArena` and commits every Cut and representation index atomically in a single `WriteTransaction`, recovering cleanly across restarts via `McpServer::reopen`.
- Exposes five tools (`put_record`, `read_record`, `preview_patch`, `rollback_cut`, and `verify_proof`), server-authorized `UseClassSieve` + `ProtoArc::select` disclosure planes, `WatchSet` resource subscriptions (including rollback notifications), and offline `ProofEnvelope` verification.

---

## 8. Cold-Spine Ordered Indexes, Split Folding, and Demand-Driven Catalogs

ProtoArc 0.9.2 closes the loop between persistent PA3B ordered Patricia maps, native storage-provider B-tree/LSM indexes, and `FunctorDemand`:

- **Cold-spine PA3B mutations without a hot RAM map.** `OrderedDelta::apply_cold_into_tx` and `OrderedDelta::commit_cold_into_tx` traverse only the O(|delta| · log₁₆ N) modified PA3B spine directly from `prev_root` (including multi-level Patricia upward-suction collapses on deletes and cold preservation of chunked `ColdBytes` values), mirroring the same delta and canonical root watermark atomically into `WriteTransaction::as_ordered_writer()` across Redb, SQLite, and Fjall.
- **Single-plan multi-replica patches and O(1) manifest pins.** Leaders replicating a split across zones plan the delta once with `OrderedDelta::plan_cold_patch` or `plan_cold_patch_with_leaf_children` (`ColdOrderedPatch`) and stage the exact verified blocks into every replica transaction while attaching GC-traceable leaf child edges so manifests pin O(1) roots.
- **Streaming PA3B decoding and verified bucket caching.** Cold ordered reads and mutations decode PA3B buckets through a fail-closed, zero-copy streaming parser, and `OrderedBucketCache` (`ColdOrderedView::with_cache`, `SnapshotOrderedView::open_with_cache`, `OrderedIndexCatalog::open_view_with_cache`) caches verified decoded buckets safely across repeated queries without ever trusting unverified blocks.
- **Split-invariant folding and cold sparse proofs.** `fold_cold_roots` folds disjoint dynamic split roots into a canonical root bit-for-bit identical to a single unsplit `OrderedProtoMap` across SHA-256, BLAKE3, and Keccak-256 while reading only the shared top spine. `prove_cold_range` and `prove_cold_morton_box` emit offline-verifiable range and 2D spatial proofs directly over cold storage or a `FoldedBlockReader`.
- **Demand-driven index maintenance (`OrderedIndexCatalog`).** Registers ordered secondary indexes on `FunctorDemand` so writes disjoint from an index's read region short-circuit via the dense u128 `RegionMask::is_disjoint` fast path (6 ns/op) and dynamic algorithms can be registered or released at runtime (`register_index_demand` / `release_index_demand`). See [examples/padb](../examples/padb/README.md) for a full Spanner-inspired multi-plane, 2D Morton split database built on these primitives.

---

## 9. Runtime Indexing Profiles, Demand-Driven Caching, and Opt-In Multi-Hash

ProtoArc 0.9.2 cleanly separates hash-defining commitment profiles (`ProtoArcProfile`) from non-hash-defining runtime indexing and caching presets (`IndexingProfile`):

- **Single-hash SHA-256 by default, opt-in multi-hash.** Default builds of protoarc-rule, protoarc-tree, protoarc-wire, protoarc-wasm, and protoarc link SHA-256 only (`provisional_sha256_profile`, `provisional_radix16_sha256_profile`, `ProtoArcProfile::sha256`, `ProtoArcProfile::v2_radix_maps_sha256`) so zkVM guests, WebAssembly modules, and standard hosts carry zero unrequested hash crates. Enable Cargo features `blake3`, `keccak256`, or `multihash` only when multi-algorithm commitments are configured.
- **Explicit runtime indexing presets (`IndexingProfile`).** Changing `IndexingProfile` never changes canonical `TreeHash` commitments or proof formats. Four presets cover common host roles and expose `.derived_cache()`, `.weighted_derived_cache()`, `.ordered_bucket_cache()`, `.decode_options(map_scheme)`, `.verify_mode()`, and `.sync_mode()` builders:
  - `IndexingProfile::stateless_verifier()` — zero unpinned retention and zero bucket cache with `VerifyMode::OnRead` for light clients, DA share verifiers, and guests.
  - `IndexingProfile::beam_explorer()` — skips Cut-pin reverse indexing (`track_cuts: false`), bounds unpinned memo retention, and pairs a compact 256-bucket ordered cache with buffered trusted-metadata reads for 4,096+ speculative branch sweeps.
  - `IndexingProfile::reactive_indexed()` — Cut-aware entry/byte-bounded `DerivedCache`, 4,096-bucket `OrderedBucketCache`, and `FunctorDemand` short-circuiting for interactive services and PaDB replicas.
  - `IndexingProfile::protected_slab()` — Cut-aware demand hydration memoization, isolated 512-bucket cache, `VerifyMode::OnRead`, and `SyncMode::Synced` for cold `MmapProtectedSlab` and scoped `EncryptedBlockStore` domains.
- **Multi-derivation keying and representation bridging.** Key a single cache by `(region_hash, DerivationId)` (`get_or_compute_by_region_for`, `memoize_derivation_for_mask*`) so multiple schemas, descriptor revisions, and encodings coexist without aliasing. `DerivationId::for_rep`, `for_proto_wire`, `for_proto_wire_exact`, and `for_schema_encoding` connect `RepId` (including `RepId::ProtoWireExact`) directly to `FunctorDemand::register_rep` / `release_rep`.
- **Zero-hashing volatile fast path with automatic promotion.** `DerivedCache::memoize_for_arc` keys hot unhashed `ProtoArc` trees by live `Weak<ProtoNode>` identity without triggering SHA-256 hashing; once `tree_hash()` is computed (for example at a Cut commitment), the next lookup transparently promotes the cached value to `(root_hash, DerivationId)` for cross-fork reuse with zero recomputation.
- **Lazy secondary indexes and logarithmic churn scaling.** `DerivedCache` materializes its `BTreeMap` region LRU index lazily on first capacity eviction and its inline `RootDerivations::One | Many` Cut-pin reverse index lazily on first `pin_cut`, eliminating per-entry `BTreeMap` and `Vec` overhead on under-capacity or non-Cut sweeps while keeping sustained churn flat at ~550–590 ns/op across 1M ops at 250k resident entries. Tune dead-weak probing via `DerivedCachePolicy::dead_sweep_probe` (default `DEFAULT_DEAD_SWEEP_PROBE = 16`).
- **Separate guaranteed Cut retention vs. unpinned eviction budgets.** Under the default `CacheBudgetScope::UnpinnedOnly`, `max_entries` and `max_bytes` bound strictly the evictable unpinned pool (`unpinned_entries`, `unpinned_bytes_resident`), while Cut-pinned roots (`pin_cut_shared` / `release_cut_shared`) are accounted separately in `pinned_entries` and `pinned_bytes_resident` and are exempt from unpinned capacity pressure and `oversize_skips`. Opt into a total-resident soft ceiling with `.with_scope(CacheBudgetScope::TotalResident)`.

```rust
use bytes::Bytes;
use protoarc::prelude::*;

let profile = IndexingProfile::reactive_indexed();
let cache: DerivedCache<Bytes> = profile.weighted_derived_cache();
let id = DerivationId::for_proto_wire_exact("my.app.State", None);
let (encoded, was_hit) = cache.memoize_for_arc(&arc, id, || -> Result<Bytes, ()> {
    Ok(Bytes::from_static(b"..."))
})?;
let stats = cache.stats();
assert_eq!(stats.bytes_resident, stats.pinned_bytes_resident + stats.unpinned_bytes_resident);
```

---

## 10. Fail-Closed Structural Block and Closure Verification

When importing untrusted blocks, validating storage providers, or serving projected cold stores across guest ABI boundaries, `verify_protoarc_block` and the `verify_closure*` family verify structural integrity in one call (re-exported at `protoarc::` and `protoarc::prelude`):

- `verify_protoarc_block(hash, bytes, expected, allowed_mode) -> Result<VerifiedBlock, ProviderError>` validates all 15 v3/v3.1 block kinds across SHA-256, BLAKE3, and Keccak-256: 4-byte magic, redaction mode consistency, structural body decoding, exact cryptographic digest, and typed child expectations (`ExpectedBlockKind::{Any, Message, Bucket, Node, ByteChunkRoot, ByteChunkSubtree, CollectionRoot, CollectionSubtree, MapRoot, PlainHashHiddenChunk}`). Fails closed on format v2 blocks, opaque non-ProtoArc blobs (including `PARM`), tampered bytes, malformed bodies with matching raw digests, empty `PA3I` nodes, and type confusion (`Bytes` vs. `String` chunks, `MapRoot` vs. `CollectionRoot`, `Message` vs. `Bucket`).
- `verify_closure` and `verify_closure_with` walk the transitive DAG closure from one or more typed roots, propagating redaction mode down parent-to-child edges, handling `PH3H` hidden chunk markers automatically, re-checking shared DAG nodes across multiple incoming expectations, and failing closed with `ProviderError::MissingBlock` on any absent block.
- `verify_closure_allowing_missing` takes an `on_missing(hash, expected)` callback for partially hydrated or disclosure-projected guest stores that need to record expected kinds for absent cold subtrees while strictly verifying every present block.

---

## 11. Zero-Serde Cut Transition Witnesses for zkVMs and WebAssembly

ProtoArc 0.9.2 adds sparse Radix-16 map update witnesses (`WitnessFieldEdit::MapCollection`, `verify_and_update_radix16_v1*`, `verify_and_update_batch_tree`) and self-contained Cut transition witnesses (`CutTransitionWitness`, `CutTransitionJournal`, `ProofEnvelope::CutTransition`) so a zkVM guest or WebAssembly module can verify an entire authenticated state + derived-index transition (`S0 -> S1`, `I0 -> I1`) directly from canonical `proof.proto` wire bytes with zero `serde`, zero `postcard`, and zero schema code generation:

- **Host side (protoarc):** Build witnesses directly from `ProtoArc::build_transition_witness` or `CommittedDerivedIndex::build_transition_witness` (across SHA-256, BLAKE3, and Keccak-256) and serialize via `.to_wire_bytes()`.
- **Guest side (protoarc-rule only, no-std + alloc):** Call `verify_cut_transition_wire_with_rule::<MyPrecompileHasher>(wire_bytes, cfg, rule_fn)` to verify the sparse state and derived-index transitions plus any attached pre- or post-transition read/absence proofs and emit canonical `CutTransitionJournal` wire bytes.
- **WebAssembly (protoarc-wasm):** Call `verify_cut_transition_wire`, `verify_cut_transition_status_wire`, or the C-ABI export `protoarc_verify_cut_transition`.

See [examples/zk-transition](../examples/zk-transition/README.md) for a complete runnable host + no-std guest walkthrough with drop-in `RuleHasher` adapter snippets for Jolt Whiteout, Open Magnetar, and RISC Zero.
