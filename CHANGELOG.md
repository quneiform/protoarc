# Changelog

All notable changes to ProtoArc are documented in this file.

## [0.9.2] - 2026-12-28

### Cold-Spine Ordered Mutations, Split-Invariant Folding, and FunctorDemand Index Maintenance
- **Cold-spine ordered PA3B mutations and atomic native acceleration (protoarc-tree::ordered):**
  Added `OrderedDelta::apply_cold_into_tx`, `OrderedDelta::commit_cold_into_tx`, `OrderedProtoMap::apply_delta_cold_into_tx`, and `ColdOrderedMutationStats`. Ordered index updates now traverse only the O(|delta| · log₁₆ N) modified PA3B spine directly from `prev_root` (including multi-level Patricia upward-suction collapses on deletes and cold preservation of chunked `ColdBytes` values) without holding a hot `OrderedProtoMap` in RAM, while mirroring the exact delta and canonical root watermark atomically into `WriteTransaction::as_ordered_writer()` across Redb, SQLite, and Fjall.
- **Fail-closed, multi-algorithm `ColdOrderedView` and cold-sparse proofs (protoarc-tree::ordered, protoarc-tree::morton):**
  Fixed `ColdOrderedView::load_bucket` to verify PA3B block digests fail-closed under the active hasher and tag decoded child and chunked-value hashes with `alg.algorithm_id()` (supporting SHA-256, BLAKE3, and Keccak-256 uniformly). Added `fold_cold_roots`, `FoldedOrderedRoot`, `FoldedBlockReader`, `ColdFoldStats`, `prove_cold_range`, `prove_cold_morton_box`, `ColdOrderedView::prove_range`, and `ColdOrderedView::prove_morton_box` so disjoint split roots fold into bit-for-bit canonical unsplit roots reading only the shared top spine and produce offline-verifiable proofs without hydrating untouched subtrees.
- **Demand-driven ordered index catalog (protoarc-tree::ordered):**
  Added `OrderedIndexSpec`, `StagedOrderedIndexCommit`, and `OrderedIndexCatalog` backed by `FunctorDemand`, connecting region-mask demand registration/release (`0 -> 1` / `1 -> 0`) and `affected_derivations(write_mask)` disjoint-write short-circuiting directly to cold-spine `commit_cold_into_tx`, native `OrderedWriter` mirroring, and auto-dispatching `SnapshotOrderedView` reads.
- **PaDB refactored onto core 0.9.2 primitives (examples/padb):**
  Removed PaDB's hand-rolled cold Patricia folder (`prefix_fold.rs`), custom recursive dehydration/hydration helpers, and hot per-split `OrderedProtoMap` mirrors in favor of core `OrderedIndexCatalog` (`FunctorDemand`), `OrderedDelta::plan_cold_patch_with_leaf_children`, `ColdOrderedView::with_cache`, `ProtoArc::dehydrate_with`, `hydrate_region_with`, `fold_cold_roots`, `prove_cold_morton_box`, and fail-closed `verify_closure` audits (`verify_split_closures`), including dynamic `register_index_demand` / `release_index_demand` for on-demand Keccak-256 roots across dynamic 2D Morton splits, O(1) manifest pinned roots via GC-traceable leaf child edges, single-plan multi-replica patch staging, and single-transaction 2PC prepare cleanup.
- **Demand-driven generic caching, O(log N) eviction scaling, and separate pinned retention accounting (protoarc-tree::functor, protoarc-tree::multirep, protoarc-tree::node):**
  Extended `DerivedCache` with multi-derivation `(region_hash, DerivationId)` memoization (`memoize_derivation_for_mask*`, `get_or_compute_by_region_for`, `evict_region_derivation`, `pin_cut_shared` / `release_cut_shared`), unified entry and byte-weighted LRU retention (`DerivedCachePolicy`, `CacheBudgetScope`, `CacheWeight`, `DerivedCacheStats`, `set_policy`, `oversize_skips`, automatic dead `Weak<ProtoNode>` sweeping), and a zero-hashing volatile `ProtoArc` fast path (`memoize_for_arc`, backed by `ProtoArc::cached_tree_hash` with transparent promotion to content-addressed keys once hashed). Replaced linear eviction, Cut release, and volatile dead-reference scans with O(log N) `BTreeMap` LRU tracking, O(d) per-root pin indexes, and zero-allocation configurable bounded rolling dead-`Weak` probing (`DerivedCachePolicy::dead_sweep_probe`, default `DEFAULT_DEAD_SWEEP_PROBE = 16`, supporting `0` through `usize::MAX`). Separated Cut-pinned retention (`pinned_entries`, `pinned_bytes_resident`) from the unpinned eviction budget (`unpinned_entries`, `unpinned_bytes_resident`, default `CacheBudgetScope::UnpinnedOnly`) so guaranteed Cut retention never starves unpinned eviction pools or triggers `oversize_skips`. Added `RepId::ProtoWireExact`, `DerivationId::for_rep` / `for_proto_wire` / `for_proto_wire_exact` / `for_schema_encoding`, and `FunctorDemand::register_rep` / `release_rep` / `region_for_rep` so serialized schema wire caches and projected reads reuse the same demand abstraction as secondary indexes and folds.
- **Public fail-closed structural block verification and DAG closure walker (protoarc-tree::provider, protoarc):**
  Added `ExpectedBlockKind`, `VerifiedBlock`, `verify_protoarc_block`, `verify_closure`, `verify_closure_with`, `verify_closure_allowing_missing`, and `ProviderError::MissingBlock` (re-exported alongside `verify_block_digest`, `extract_protoarc_children`, and `compute_reachable_closure` at `protoarc_tree::`, `protoarc::`, and `protoarc::prelude`). In one operation, callers validate the 4-byte v3/v3.1 block magic, redaction mode consistency, structural body encoding, cryptographic digest across SHA-256, BLAKE3, and Keccak-256, and typed parent-to-child edge expectations (rejecting `Bytes`/`String` chunk confusion, `MapRoot`/`CollectionRoot` confusion, `Message`/`Bucket` confusion, mixed-mode subtrees, legacy v2 blocks, malformed bodies, and opaque blobs while handling `PH3H` hidden chunk markers automatically).
- **Ordered-index, manifest, and FunctorDemand performance hardening (protoarc-tree):**
  - Replaced generic `BTreeMap`-allocating `PA3B` decoding in cold ordered reads and mutations with a fail-closed, zero-copy streaming parser and stack-allocated nibble packing, cutting cold 8-split SHA-256 folding latency by 2.6x.
  - Added thread-safe, verification-isolated `OrderedBucketCache` alongside `ColdOrderedView::with_cache`, `SnapshotOrderedView::open_with_cache`, and `OrderedIndexCatalog::open_view_with_cache` so repeated cold queries reuse decoded verified `PA3B` buckets without trusting unverified entries.
  - Added `ColdOrderedPatch`, `ColdOrderedPatchBlock`, `OrderedDelta::plan_cold_patch`, `OrderedDelta::plan_cold_patch_with_leaf_children`, and `OrderedIndexCatalog::plan_delta_with_leaf_children` so replicated leaders plan cold-spine patches once and attach GC-traceable leaf child edges for O(1) manifest pinned roots.
  - Backed `MemProvider` manifests with a persistent HAMT (`PersistentMap<String, Arc<PublishedManifest>>`) with zero-allocation borrowed lookups, eliminating O(manifests) full-table clones under `SyncMode::Synced`, and backed `SqliteProvider` and `FjallProvider` buffered block/edge state with `PersistentMap` alongside warm reader-connection pooling and `prepare_cached` statements in `SqliteProvider`.
  - Short-circuited single-index `OrderedIndexCatalog` updates with the dense u128 `RegionMask::is_disjoint` fast path, cutting disjoint-write skip latency from 125 ns to 6 ns per op.

- **Explicit runtime indexing profiles, lazy secondary cache indexes, opt-in multi-hash, zero-clone proof verification, and scoped encrypted-store naming (protoarc-rule, protoarc-tree, protoarc-wire, protoarc-wasm, protoarc):**
  Added non-hash-defining `IndexingProfile` presets (`stateless_verifier`, `beam_explorer`, `reactive_indexed`, `protected_slab`) bundling `DerivedCachePolicy`, `OrderedBucketCache` sizing, `FunctorDemand` routing, `VerifyMode`, and `SyncMode` alongside single-hash commitment helpers (`provisional_sha256_profile`, `provisional_radix16_sha256_profile`, `ProtoArcProfile::sha256`, `ProtoArcProfile::v2_radix_maps_sha256`). Made `DerivedCache`'s `unpinned_region_lru` `BTreeMap` and `RootDerivations::One | Many` Cut-pin reverse index materialize lazily only on capacity pressure or `pin_cut`, eliminating eager secondary-index allocations on under-capacity and non-Cut sweeps. Renamed `EncryptedTeeBlockStore`, `wrap_key_for_attested_tee`, and `unwrap_key_in_attested_tee` to `EncryptedBlockStore`, `wrap_scoped_class_key`, and `unwrap_scoped_class_key` (keeping deprecated aliases) to reflect scoped encrypted-at-rest storage without implying hardware attestation. Gated `blake3` and `keccak256` (`sha3`) behind opt-in `blake3`, `keccak256`, and `multihash` Cargo features so default builds compile single-hash SHA-256 only, and replaced per-step map/slice cloning in `protoarc-rule` proof verifiers (`verify_proof_with`, `verify_map_field_absence_with`, `walk_km_steps_up`) with zero-allocation borrowed merged views.

- **Linear batch mask construction and batch hydration-demand updates (protoarc-tree::mask_tree, protoarc-tree::hydration):**
  Added `RegionMask::from_paths` (building normalized region masks in a single `MaskTree<Presence>` pass instead of repeated quadratic binary unions), upgraded `RegionMask::from_mask` to O(K log K), and added `HydrationDemand::apply_path_deltas` and `HydrationDemand::apply_region_delta` so multi-branch schedulers update shared demand counts in O(Δ) before recomputing `active_region()` once.
- **Core algorithms reference, interactive WebAssembly guided tour, and live-forking benchmarks (CORE-ALGORITHMS.md, docs/protoarc-tour.html, examples/tour-wasm, bench/protoarc-05-suite):**
  Added `CORE-ALGORITHMS.md`, a standalone Rust-to-WebAssembly guided tour (`docs/protoarc-tour.html` powered by `examples/tour-wasm` with zero `serde` and zero `wasm-bindgen`), and two new benchmark tracks in `bench/protoarc-05-suite` evaluating 4,096-wide structured-state beam search (`track_beam`) and 4,096- to 65,536-fork microVM virtual-device and control-plane checkpoint sharing (`track_vmm`).

### Zero-Serde Cut Transition Witness Kit for zkVMs and WebAssembly
- **Sparse Radix16V1 map updates and Cut transition witnesses (proto/protoarc/proof.proto, protoarc-rule, protoarc-tree, protoarc-wasm):**
  Added `WitnessFieldEdit::MapCollection`, `verify_and_update_radix16_v1` / `verify_and_update_radix16_v1_with`, `verify_and_update_batch_tree`, `CutTransitionWitness`, `CutTransitionJournal`, `ProofEnvelope::CutTransition`, `verify_cut_transition` / `verify_cut_transition_with` / `verify_cut_transition_with_rule`, and one-line canonical wire verifiers `verify_cut_transition_wire_with` / `verify_cut_transition_wire_with_rule` across SHA-256, BLAKE3, and Keccak-256 with Buffa wire-parity verification. Updated `diff_nodes_to_witness` and `MerkleMap::witness_update` to emit sparse O(k log₁₆ N) Radix16V1 map updates across all supported hash algorithms, added `ProtoArc::build_transition_witness`, `CommittedDerivedIndex::apply_state_transition_with`, and `CommittedDerivedIndex::build_transition_witness`, and exposed `verify_cut_transition_wire` / `verify_cut_transition_status_wire` / `protoarc_verify_cut_transition` in protoarc-wasm.
- **Minimal no-std zkVM transition example (examples/zk-transition):**
  Added a standalone no-std guest verifier (`protoarc-zk-transition-example`) depending strictly on `protoarc-rule` (zero serde, zero postcard, zero buffa) demonstrating S0 to S1 state and derived-index transitions with append-only rule checks and drop-in adapter snippets for Jolt Whiteout, Open Magnetar, and RISC Zero.

## [0.9.1] - 2026-12-26

### Standard ArcStar Descriptor Library
- **Bundled stdarc descriptors (stdarc/, crates/protoarc-stdarc):**
  Promoted reusable ArcStar protocol, C ABI, DER, and JSON-in-Proto schemas into `stdarc/` and the `protoarc-stdarc` crate (`protoarc::stdarc` behind the `stdarc` feature):
  - Network headers (`stdarc/net/`): Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6 (with RFC 5952 IPv6 address formatting in `protoarc-layout`), ICMP, ICMPv6, TCP, TLS (record, handshake, and RFC 6520 heartbeat headers), UDP, and DNS with Wireshark-style filters and next-layer dispatch chains.
  - C FFI and ABI structs (`stdarc/cffi/`): POSIX `Timespec`, `Timeval`, `SockaddrIn`, `Elf64Ident`, `Elf64Ehdr`, and `ProcessControlBlock`.
  - X.509 DER building blocks (`stdarc/x509/`): `Certificate`, `TbsCertificate`, `AlgorithmIdentifier`, `Name`, `Validity`, and `Extension`.
  - Canonical JSON-in-Proto (`stdarc/json/json.proto`): `stdarc.json.Value`, `Array`, and `Object`.
- **Descriptor-set and source-info build helper (protoarc-codegen):**
  Added `Build::include_source_info` and `Build::compile_descriptor_set` so descriptor-only crates and JSON Schema generators can retain `.proto` comments from `source_code_info`.

### Typed ProtoJSON, Draft 2020-12 JSON Schema, and Storage-Backed MultiRep
- **Strict RFC 8259 typed ProtoJSON, WKTs, and schemaless JSON-in-Proto (protoarc-wire::json):**
  Added zero-dependency strict RFC 8259 JSON parsing and encoding supporting both canonical identity classes: schema-typed ProtoJSON (`from_json`, `to_json`, `JsonScheme`) producing identical tree hashes to `CanonicalScheme` binary wire across camelCase/snake_case, 64-bit integer strings, enums, real `oneof` exclusivity, strict base64 bytes, maps, and standard well-known types (`Value`, `Struct`, `ListValue`, `Empty`, `Timestamp`, `Duration`, `FieldMask`, scalar wrappers, and `Any`); and schemaless canonical JSON-in-Proto (`from_json_value_crep`, `to_json_value_crep`, `canonicalize_json_number`) conforming to `stdarc.json.Value` so all equivalent JSON documents share one canonical tree hash and wire encoding without IEEE-754 precision loss or integer overflow.
- **Mask-aware Draft 2020-12 JSON Schema and source comments (protoarc-wire::json_schema):**
  Added `message_to_json_schema`, `message_to_json_schema_with_fds`, and `SourceComments` (covering messages, fields, enums, enum values, services, and RPC methods) to derive Draft 2020-12 JSON Schemas with `$defs`/`$ref` cycle handling, optional inline mode (`inline_refs`), explicit `required_fields` overrides for edition 2023 messages, recursive `ProjectionMask` disclosure filtering, standard WKT schemas, real `oneof` exclusivity, and `.proto` comment descriptions directly from compiled descriptors.
- **Incremental storage-realizable bipartite MultiRep index (protoarc-tree::multirep):**
  Added `CrepKind` (with deterministic `schema_fingerprint` isolation per message type), `CrepId`, `MrepId`, `JsonRepParams`, `RepId` (including parameterized `ProtoJson` and `ProjectedJson`), `RepDemand`, `RepNodeBuilder`, `MultiRepArc`, `RepArena`, and `SnapshotRepIndex`. A single realized physical buffer (`PARM`-framed zero-copy `Bytes`, deduplicated before framing) can be explicitly linked to multiple canonical identities while a single canonical identity holds multiple parameterized spellings. Links live in an `OrderedProtoMap` (`PA3B`) paired with per-block reference counts and a persistent nibble-radix GC pin tree (`MrepPinTree`), commit incrementally in O(Δ log N) blocks via `RepArena::stage_into_tx` alongside any caller Cut transaction, verify `PARM` framing and SHA-256 digests on cold read and reload, integrate with `reclaim_unreachable`, shift repeated-element caches accurately on `EditOp::Remove`, and splice untouched JSON subtrees verbatim across copy-on-write `fork_multirep` edits.

### Pure-ProtoArc MCP Server Example
- **Runnable stdio MCP server (examples/mcp-server):**
  Added a standalone, self-contained (zero `serde_json`, zero `tokio`) stdio JSON-RPC 2.0 MCP server deriving disclosure-filtered `tools/list` JSON Schemas directly from `mcp_notes.proto`, interning raw JSON tool arguments verbatim in a storage-backed bipartite `RepArena`, atomically committing each Cut and representation index in a single `WriteTransaction` with crash-safe `McpServer::reopen`, and exposing copy-on-write Cuts, speculative dry-run `preview_patch` with MultiRep JSON splicing, server-authorized `UseClassSieve` + `ProtoArc::select` disclosure planes, `WatchSet` resource subscriptions (including rollback notifications), Cut rollback, and offline `ProofEnvelope` verification reporting both proven value and field path.

## [0.9.0] - 2026-12-26

### Zero-Copy Block Buffers and Unified Configurable Sharded Pool
- **Zero-copy `bytes::Bytes` block interface (protoarc-tree, protoarc-store-fjall, protoarc-store-redb, protoarc-store-sqlite, protoarc-wire, protoarc-sim):**
  Switched `BlockStore` and `BlockReader` from `Arc<[u8]>` to `bytes::Bytes` (`bytes` 1.10). `MmapProtectedSlab`, `ProtectedSlabProvider`, and `FjallProvider` now hand back zero-copy `Bytes` backed directly by `FrozenLeaf` and `fjall::UserValue` via `Bytes::from_owner` with zero memcpy while keeping underlying mappings pinned.
- **Unified `ShardedBlockStore` and `SharedBlockPool` with configurable shards (protoarc-tree):**
  Backed `SharedBlockPool` directly on `ShardedBlockStore<MemStore>`, added `DEFAULT_SHARD_COUNT` (64), `SharedBlockPool::with_shards`, `from_sharded`, `shard_count`, `as_sharded`, `MemProvider::new_pooled_with_shards`, `ShardedBlockStore::with_shards`, `shard_for`, `shards`, `in_memory_default`, and `BorrowedBlockReader` support across `MemStore`, `ShardedBlockStore`, and `SharedBlockPool`.

### Canonical Proof Wire Format and Lightweight WebAssembly Verifier
- **Deterministic Protobuf proof wire format (proto/protoarc/proof.proto, protoarc-rule, protoarc-wire):**
  Added the canonical Edition 2023 proof wire schema in `proto/protoarc/proof.proto` alongside a zero-dependency no-std + alloc encoder and decoder in `protoarc_rule::proof_codec` covering `FieldProof`, `ByteRangeProof`, `FieldByteRangeProof`, `CollectionProof`, `KeyedMapInclusionProof`, `KeyedMapAbsenceProof`, `MapFieldAbsenceProof`, `CutCommitment`, `CutWindowedWashoutProof`, and versioned `ProofEnvelope`. Verified byte-for-byte wire parity against Buffa-generated protobuf types across SHA-256, BLAKE3, Keccak-256, None/PlainHash modes, and exact IEEE-754 float/double bit patterns.
- **Standalone WebAssembly verifier crate (crates/protoarc-wasm):**
  Added protoarc-wasm, depending strictly on protoarc-rule with zero Buffa, prost, or I/O dependencies. Exports a safe Rust wire verification API and a minimal C-ABI WebAssembly interface compiling to 268 KiB raw (79.3 KiB gzipped) under the `wasm-release` profile.

### API Ergonomics, Direct Reflection, and Protobuf Compatibility
- **Curated front door and build-script helper (protoarc, protoarc-codegen):**
  Added `protoarc::prelude` for everyday tree, diff, proof, storage, and wire workflows. Added the optional `build` feature on protoarc-codegen (`protoarc_codegen::Build`) bundling vendored `protoc`, `buffa-build`, and ProtoArc's built-in `protoarc/*.proto` schemas into a single builder call.
- **Direct zero-wire-roundtrip reflection (protoarc-wire::reflect):**
  Added `proto_node_to_dynamic`, `dynamic_to_proto_node`, `ProtoNodeReflectExt`, and `active_oneof_field` to convert directly between hot `ProtoNode`/`ProtoArc` trees and `DynamicMessage` without intermediate wire encode/decode, with full support for nested messages, real `oneof` exclusivity validation, maps (including `MerkleMap`), repeated lists, and unknown fields.
- **Protobuf compatibility matrix and prost interop guide (docs/protobuf-compatibility.md, tests/protobuf_compatibility.rs):**
  Documented and differentially tested proto2/proto3/Edition 2023 presence semantics, oneof replacement and clearing, ordered repeated edits, duplicate map-key last-wins resolution, unknown-field preservation across schema evolution, exact vs. canonical equality, and prost wire interop.

### Streaming Remote Cold-Block Transport and Hydration Fix
- **Batched and streaming remote CAS transport (protoarc-tree::remote_transport):**
  Added `RemoteBlockTransport`, `RemoteBlockStore` (combining a local sharded cache with fail-closed digest verification on every fetch, per-hash singleflight coalescing, batched `get_many`, and streaming `prefetch_closure`), and zero-dependency HTTP/1.1 `HttpCasTransport` supporting both `Content-Length` and chunked transfer encoding.
- **Custom chunk configuration preservation in hydration (protoarc-tree::hydration):**
  Fixed `hydrate_region`, `dehydrate_region`, `evict_alg_region`, and `decode_cold_child` to preserve each node's `ChunkTreeConfig` instead of resetting custom configurations to provisional defaults.

### ArcStar Ergonomics and Foreign-Struct Examples
- **Concise ArcStar schemas, layout patching, and packet dissection (proto/protoarc/arc.proto, proto/protoarc/arcstar_dissect.proto, protoarc-layout, protoarc-der, protoarc-view):**
  Added short `arc.*` option shorthands (extensions 50880–50891 and 50894–50896), Wireshark-style dissection metadata (extensions 50873 and 50874 in `arcstar_dissect.proto`), native 32-bit and 64-bit Protobuf scalar width defaults, explicit padding/alignment controls plus `Abi.ignore_padding` (skipping padding reads from `ByteSource`), layout encoder/patcher (`to_layout`, `patch_layout`, `patch_field`), layered packet dissector (`dissect_layers`, `PacketDissection::patch_field_by_filter`), chunked `Pages`/`InTree` builders, and `DerScheme::from_defaults`.
- **Runnable foreign-struct examples (examples/arcstar):**
  Added four external-proto examples compiled at build time via `protoarc_codegen::Build`: cross-ABI C struct sharing (`c_struct_cross_abi_sharing`), X.509 DER certificate fleet sharing (`x509_fleet_sharing`), paged guest RAM copy-on-write (`paged_guest_ram_cow`), and layered Ethernet/IPv4/TCP/HTTP/JSON wire-frame dissection and sub-packet proving (`wireshark_http_packet`).

## [0.8.0] - 2026-12-26

### Cold Sub-Value Byte Ranges and no-std Update Witnesses
- **Cold byte-range reads and PatchTree mutations (protoarc-tree, protoarc-view):**
  Added `get_bytes_slice`, `get_bytes_slice_hydrating`, `get_bytes_len_hydrating`, `fork_patch_hydrating`, `fork_patch_with_inverse_hydrating`, and `prove_byte_range_hydrating` on `ProtoArc`, plus `ColdInTree` and `put_patch_hydrating` in protoarc-view. Reads, proofs, and fixed-width sub-chunk overwrites over cold chunked bytes or string leaves now touch only the ancestor spine and dirty 4 KiB chunks without hydrating untouched chunks.
- **no-std byte-range update witnesses (protoarc-rule, protoarc-tree):**
  Added `FieldByteRangeUpdateWitness`, `verify_and_update_field_byte_range`, and `witness_byte_range_overwrite` (hot and cold-hydrating) across SHA-256, BLAKE3, Keccak-256, None/PlainHash redaction modes, and Radix-16 map paths, with chunk-boundary-safe UTF-8 validation on string leaves.

### Unified Codegen Structural Sharing and Radix-16 Select Parity
- **Sub-record structural sharing in generated Merkle wrappers (protoarc-codegen):**
  Upgraded generated `<Msg>Merkle` wrappers to preserve unchanged nested sub-message nodes, Radix-16 Merkle maps, byte buffers, and cached 4 KiB leaf digests across mutations. Completed incremental `patch_cached_arc` across nested, map, repeated, oneof, and unknown-field deltas, and added zero-wire `from_arc`, typed copy-on-write editors (`edit_sub_*`, `edit_map_*`, `edit_vec_*`), `apply_patch_tree`, `select_arc`, `region_hash`, and `witness_byte_range_overwrite`.
- **Radix-16 projection parity (protoarc-tree):**
  Completed native `MerkleMap` support across `select`, `drop`, `apply`, and `select_hydrating`, preserving `MapScheme::Radix16V1` and hydrating only the O(k log_16 N) requested key paths on cold projections.

### First-Class ArcStar Crates
- **Workspace and facade promotion (protoarc-arcstar, protoarc-der, protoarc-layout):**
  Promoted the descriptor-driven non-protobuf binary commitment stack — including `arcstar.proto` (options 50871 and 50872), `arcstar_lowering.proto`, and `docs/arcstar-spec.md` — to top-level workspace crates and optional root features (`arcstar`, `der`, `layout`). Added bidirectional `RangeProof::from_protoarc_byte_range_proof` conversion and a 36-certificate MIT/Apache-2.0 synthetic X.509 v3 DER test corpus for clean public builds.

### Declarative Cut-Bound Derived Indexes and Cross-Worker Shared Block Pool
- **Declarative derived secondary indexes (proto/protoarc/derived_index.proto, protoarc-rule, protoarc-tree, protoarc-wire):**
  Added protobuf field option 50403 (`protoarc.derived_index`) for cumulative counts, windowed interval sets, and concept-group rollups; descriptor extraction via `extract_derived_index_specs`; O(|delta| log_16 N) structural map diffing (`MerkleMap::try_diff_entries`); incremental `CommittedDerivedIndex` maintenance with zero-count pruning, exact interval un-coalescing on deletion, and a bridge into `CutBoundDerivedIndex`; and no-std `protoarc.cut.v1` `CutCommitment` verifiers for inclusion, matched absence, chunked windowed washout (opening 16 to 32 bracketing bytes), and cut-to-cut transitions.
- **Cross-worker shared block pool and O(1) branching (protoarc-tree):**
  Added a 64-shard content-addressed `SharedBlockPool`, `MemProvider::new_pooled`, `branch_head`, `import_pooled_closure`, `dehydrate_pooled`, and `sweep_retained` so parallel branched workers share newly computed subtrees without duplicating block buffers while keeping per-worker manifests, snapshots, and garbage collection isolated.

### Formal Verification and Library Hardening
- **TLC-verified 6-model TLA+ suite and runtime fixes (proofs/tla, protoarc-tree):**
  Landed cut-pinned LRU protection in `RegionMemoStore`, `pending_unreclaimed` checkpoint WAL draining in `ProtectedSlabProvider`, and a 24-check TLC suite (6 positive models across 19.57 million distinct states plus 18 bug-injection negative controls).
- **Six P0 library hardening fixes (protoarc-codegen, protoarc-tree):**
  Fixed proto3 zero-reset diffing in generated Merkle wrappers, fail-closed cold-bucket handling in `IncrementalMapFold` and `MerkleMap::try_for_each_entry`, 32-bit Möbius weights in `RegionMask` past 127 overlapping masks, Möbius exclusion safety and `MerkleMap` traversal in cross-cut differencing, non-canonical chunk-tree DAG amplification guards (while allowing canonical trailing singleton non-root chunk nodes), and OS-evictable file slab defaults plus closed-epoch guards in `CasArena`.

## [0.7.1] - 2026-12-25

### Canonical region_hash and Singleflight Region-Hash Memoization
- **`ProtoArc::region_hash` & Hydrating Cold-Spine Digest (`protoarc-tree::region_hash`, `protoarc`):**
  Added `ProtoArc::region_hash`, `region_hash_with_alg`, `region_hash_hydrating`,
  `region_hash_hydrating_with_alg`, and `TAG_REGION_HASH` (`b"protoarc:v4:region-hash"`).
  - Returns a deterministic empty-region digest for `RegionMask::empty()` and `self.root_hash(alg)`
    in $O(1)$ without descending for `RegionMask::all()`.
  - Enforces the Frame Law (mutations disjoint from `mask` leave `region_hash(mask)` bit-identical)
    and Hot-vs-Cold parity: fully-covered child `Message`, `ColdBytes`/`ColdString`, `ColdRepeated`,
    and `Radix16V1` `MerkleMap` boundaries hash directly in $O(1)$ without descending or hydrating.
  - Fails closed (`ArcError::{ColdNode, ColdBytes, ColdList}`) on partial cold interiors without a
    `BlockStore`; `region_hash_hydrating*` fetches only cold routing spine nodes along `mask` (and
    only overlapping chunks for partial `ByteRange` slices), reading zero disjoint siblings and zero
    fully-covered cold boundary leaves.
- **Region-Hash-Keyed Singleflight `DerivedCache<V>` (`protoarc-tree::functor`, `protoarc`):**
  Extended `DerivedCache<V>` (preserving 100% of `0.7.0` APIs) with thread-safe `&self`
  region-hash memoization and per-key `(Mutex, Condvar)` singleflight coalescing:
  `get_by_region`, `insert_by_region`, `remove_by_region`, `get_or_compute_by_region`,
  `memoize_for_mask`, `memoize_for_mask_with_alg`, `memoize_for_mask_hydrating`,
  `memoize_for_mask_hydrating_with_alg`, `MemoizeError<E>`, and telemetry accessors
  (`region_len`, `region_hits`, `region_misses`, `region_coalesced`).
  - Concurrent callers requesting the same `region_hash` run `compute` once and share the exact
    `Arc<V>` handle; a RAII in-flight guard cleans up and wakes waiters on `Err` or panic so no
    caller can deadlock.
  - Unifies Harvard-architecture code/data `ClosureDigest = region_hash(RX_reachable ∪ RO_reachable)` with input
    demand `R_f` into a single `region_hash(RX ∪ RO ∪ R_f)` key, enabling confluent fork
    recombination across divergent histories.

### Hydration, Custom Radix16V1 Threshold Safety, and no-std Proof serde
- **`ColdBytes` / `ColdString` Support in `hydrate_region` (`protoarc-tree::hydration`):**
  Completed `hydrate_node_region` so cold byte/string leaves (`ColdBytes`, `ColdString`) hydrate
  from the `BlockStore` across top-level fields, `Repeated` elements, inline `Map` entries, and
  `Radix16V1` `MerkleMap` entries rather than remaining cold.
- **Custom `MapScheme::Radix16V1` Threshold Safety (`protoarc-rule::codec`, `protoarc-tree`):**
  Added `decode_node_block_any_map_scheme` and `decode_node_body_any_map_scheme` and wired them
  into `extract_protoarc_children`, `decode_cold_child`, `hydrate_node_region`, and
  `project_regional_hold` so `StorageProvider::reclaim_unreachable` and cold hydration trace
  `Radix16V1 { threshold: 0 }` and mixed-threshold `MerkleMap` blocks reliably without manual
  child-edge workarounds.
- **Lazy `MerkleMap` TRE Lookup Fix (`protoarc-tree`):**
  Fixed lazy `MerkleMap` tree-entry lookups so cold-backed `Radix16V1` map reads resolve cleanly
  against dehydrated slabs.
- **Optional `#![no_std]` `serde` Feature on `protoarc-rule` (`crates/protoarc-rule`):**
  Added optional `serde` feature (`serde = { version = "1.0", default-features = false, features = ["derive", "alloc"], optional = true }`)
  deriving `Serialize`/`Deserialize` on all proof and update-witness types for zero-boilerplate
  host ↔ zkVM guest witness transport across RISC Zero, Open Magnetar, and Lattice Jolt Whiteout.

### Canonical 0.7.1 Benchmark Manifest and Reproduction Suites
- **Single-Source-of-Truth `bench/paper_cohorts.toml` & `--paper-cohort` Invoker (`bench/`):**
  Unified cohort definitions and naming across RQ1–RQ5, added the 10-point crossover sweep,
  Track 2B `Bare HAMT (rpds)` multithreaded scaling on the exact Track 2A setup, Track 5g
  `region_hash` singleflight memoization benchmark, and RQ5.2 verifiable-negative (`Indexed
  Negative (Query)` + `Derived Index Update (Per-Write)`) ZK cohorts with mandatory cold-slab
  hydration and tamper-canary gates.

## [0.7.0] - 2026-12-24

### Byte-Range Paths, Proofs, and Radix16V1 FieldProof Integration
- **`ByteRange` on `FieldPath` (`proto/protoarc/path.proto`, `protoarc-rule`, `protoarc-wire`):**
  Added `ByteRange` (`start: u64`, optional `end: u64` for half-open `[start, end)` and
  open-ended `[start, ∞)`) at field 13 of `FieldPathElement` outside `oneof subscript`, so byte
  slices compose with direct `bytes`/`string` fields, repeated elements, map keys, and wildcards
  (e.g. `#1[*][bytes 64..128]`) while keeping V1–V6 canonical wire encodings byte-identical.
- **Byte-Range Proofs & Incremental Chunk Levels (`protoarc-rule::proof`, `protoarc-tree::byte_range`):**
  Added `ByteRangeProof`, `ChunkLevelSiblings`, `FieldByteRangeProof`, `BytesChunkLevels`
  (with incremental dirty-chunk `update_in_place`), `ProtoArc::prove_byte_range*`,
  `verify_byte_range_proof`, and `verify_field_byte_range_proof` across SHA-256, BLAKE3, and
  Keccak-256, opening only the covering chunks plus `O(log N)` siblings while reporting exact
  `opened` vs `requested` byte bounds.
- **`Radix16V1` `MerkleMap` inside `FieldProof` & `MapFieldAbsenceProof` (`protoarc-rule`, `protoarc-tree`):**
  Added `KeyedMapPath`, `CollectionSiblings::MapCollection`, and
  `MapFieldAbsenceProof::MapCollectionAbsent`, enabling `O(log_16 N)` inclusion, absence,
  nested-message, and single-page byte-range proofs directly against the enclosing `ProtoArc`
  root hash across SHA-256, BLAKE3, and Keccak-256.
- **ArcStar ↔ ProtoArc 0.7 Interop (`protoarc-view`, `protoarc-arcstar`):**
  Added `ByteRegion::to_region_mask` (bit-granular view regions → byte-granular `RegionMask`),
  `ByteRegion::prove_in` (end-to-end `FieldByteRangeProof` over `Pages` / `Radix16V1` maps),
  and `RangeProof::to_protoarc_byte_range_proof` (lossless conversion to `no_std`
  `protoarc_rule::ByteRangeProof`).
- **`MaskTree<A>` / `RegionMask` Byte-Range Algebra & Safe Annotation Maps (`protoarc-tree::mask_tree`, `proto/protoarc/mask_algebra.proto`):**
  Added sorted disjoint `byte_ranges` on `MaskNode<A>` (and `MaskTreeNode` field 3 in
  `CommittedMaskTree`) with full Möbius `-1` exclusion, `RegionMask::byte_ranges_for` /
  `root_byte_ranges`, `verify_homomorphism`, `MaskTree::map_homomorphic` (for monoid
  homomorphisms), and exact top-down Möbius `MaskTree::map_effective` (for arbitrary
  non-homomorphic annotation maps).

### FunctorDemand, Side-by-Side DerivedCache, and Vectorized Masked Maps
- **Sublinear `FunctorDemand` & Cut-Pinned `DerivedCache` (`protoarc-tree::functor`, `mask_tree`):**
  Added `MaskTree<ZSet<DerivationId>>`-backed per-region derivation demand tracking whose
  `affected_derivations(&write_mask)` restricts directly via `MaskTree::intersect` with
  untouched-field / untouched-map-key pruning in `mobius_restrict` (`1.33 us` vs `5.18 s` linear
  scan at 4,096 consumers), content-addressed `(TreeHash, DerivationId)` side-by-side derived view
  caching with cut-pinned retention (`pin_cut`, `release_cut`, `reclaim_unpinned`,
  `with_max_entries` LRU eviction of unpinned entries), and `O(|dirty|)` `IncrementalMapFold`.
- **Shape-Preserving Vectorized Masked Maps (`protoarc-tree::functor`):** Added
  `masked_map_values` (with no-op slice-change avoidance before copying buffers),
  `masked_map_fixed_bytes`, `ExecutionHint` (`ScalarInPlace`, `ColumnarBatch`, `ParallelColumnar`
  via `std::thread::scope`), and SIMD-friendly `ByteColumnKernels` (`xor_u64_le`, `add_u64_le`,
  `scale_clamp_u32_le`), verified bit-exact against plain one-by-one scalar updates across SHA-256,
  BLAKE3, and Keccak-256.
- **Fail-Closed `ByteRange` on Whole-Value Surfaces (`protoarc-tree::node`, `diff_codec`):**
  Added `ArcError::ByteRangeNotSupported` (enforced by `require_exact` across `get`, `fork`,
  `hydrate_path`, `prove`, `prove_map_absence`, and `witness_update`) and
  `DiffCodecError::ByteRangeNotSupported` (enforced by `FieldDiff::encode`).
- **EVM & ABCI/Celestia `protoarc-view` Decoders & Committed Demand Masks (`crates/protoarc-view`):**
  Promoted `protoarc-view` to a first-class workspace crate (`protoarc` feature
  `view`) with strict traced `rlp`, `ssz`, `json`, and `celestia` (512 B DA shares + Cosmos
  `TxRaw`) decoders composable with `Pages`, `Derived`, and `InTree`, plus
  `ByteRegion::to_committed_mask_tree`, `put_patch`, and the `abci_evm_before_after_bench`
  release benchmark.
- **Canonical `PatchTree` (`PFD2`), Span-Tied `DerivedCache`, & Quantitative 3-Region Disclosure (`protoarc-tree::patch_tree`, `functor`, `exposure`):**
  Added overlap-free `PatchTree` with `BytePatchOp::{Overwrite, Splice}`, canonical `PFD2` wire
  encoding (`version = 2`), sequential composition (`compose`), exact inverses
  (`fork_patch_with_inverse`), `SpanBoundDerived<V>` zero-copy carry-forward / incremental
  field planning (`DerivedCache::plan_or_carry_forward`), and `ExposureTracker::audit_byte_range_proofs`
  quantifying Carrier, Read, Opened, Collateral, Collateral-Sensitive, and cross-cut Novel bytes.
- **Unified ArcStar Layer (protoarc-arcstar, protoarc-der, protoarc-layout):**
  Added `protoarc_layout::view` over `protoarc_view::Bytes` (`Pages` / `InTree` / `Derived`)
  for single-page `Radix16V1` C-struct proofs and updated `protoarc-arcstar` `schema_root` to
  accept schemas carrying `protoarc.sieve` (50401) and `protoarc.algebra` (50402).

## [0.6.2] - 2026-12-24

### MmapProtectedSlab Zero-Heap PASG v2 Index and Linux 4 KiB Slab-Pack Fix
- **Zero-heap `PROT_READ` mmapped `PASG` v2 (`global.idx`) (`protoarc-tree::protected_slab`):**
  Replaced the eager in-heap global hash table with a `PROT_READ` memory-mapped sorted `PASG` v2
  index featuring an adaptive prefix directory and $O(|\text{delta}|)$ streaming 2-way merge on
  compaction — cutting `1.30 GiB` live anonymous heap by `98.4%` (`584 MiB` → `9.5 MiB`), cold
  reopen latency from `733 ms` → `3.55 ms`, and the zero-swap RAM floor from `768 MiB` → `64 MiB`.
- **Linux 4 KiB page-size large-chunk isolation threshold (`protoarc-tree::protected_slab`):**
  Fixed large-chunk slab isolation to `(small_capacity / 4).min(64 KiB).max(page_size)`, preventing
  slab and VMA explosion on Linux 4 KiB kernels (`49,155` → `6` slabs).
- **Index cleanup, transparent upgrade & observability (`protoarc-tree::protected_slab`):**
  Removed eager `SlabMeta::hashes` heap duplication; added transparent in-place upgrade from legacy
  `PASG` v1 `global.idx` files to v2; exposed `large_chunk_threshold()`, `delta_index_len()`, and
  `mmapped_index_len()`.

## [0.6.1] - 2026-12-23

### Dynamic Multi-Algorithm Hash Demand & Regional Materialization
- **`HashDemand` (`protoarc-tree::hydration`):** Added `MaskTree<ZSet<AlgorithmId>>`-backed
  reference-counted per-region hash algorithm registration and release, paired with
  `materialize_alg_region` and `evict_alg_region`.
- **Per-Node Cached Algorithm Management (`protoarc-tree::node`):** Added
  `ProtoNode::cached_algorithms`, `evict_cached_algorithm`, and `without_cached_algorithm` for
  selective multi-algorithm digest caching and eviction without mutating structural content.
- **Algorithm-Generic Hydration & Regional Holds (`protoarc-tree::hydration`):** Added
  `hydrate_region_with(&alg)` and `project_regional_hold_with(&alg)`, removing the hardcoded
  `Sha256Alg` assumption inside `project_held_rec`.

### Cold Hydration & Compatibility Fixes
- **Cold-to-hot `MerkleMap` hydration (`protoarc-tree::hydration`):** Fixed newly inserted keys
  being dropped during cold-to-hot hydration by comparing `MerkleMap` pointers with
  `!next_mm.ptr_eq(&cur_mm)` instead of value equality.
- **Nested `Radix16V1` `MerkleMap` cold decoding (`protoarc-tree::hydration`):** Extended
  `decode_cold_child` to decode nested `Radix16V1` `MerkleMap` collections (`0x12 MapCollection`)
  inside child `Message` nodes.
- **Deprecated module path compatibility (`protoarc-tree`, `protoarc`):** Restored deprecated
  `sealed` and `sealed_provider` module re-exports under `mmap-protected-slab` / `mmap-sealed`.

## [0.6.0] - 2026-12-23

ProtoArc 0.6 introduces the Open 4-Class Mask Algebra Engine, content-addressed `CommittedMaskTree`
(`protoarc/mask_algebra.proto`), a dense `u128` shallow-field bitmask fast path on `RegionMask`,
demand-driven partial record hydration (`HydrationDemand` + `hydrate_region` / `dehydrate_region`),
regional `Hold` closure projection (`project_regional_hold` / `project_held_hashes`), three-level
disclosure & exposure accounting (`ExposureTracker`, `novel_region_for_value`,
`check_cross_cut_differencing`), and major `ProtectedSlabProvider` / `MmapProtectedSlab`
single-`fsync` WAL, MVCC `born_seq`, and `ColdOrderedView` cache performance improvements.

### Open 4-Class Mask Algebra & Committed MaskTrees
- **`proto/protoarc/mask_algebra.proto` (`edition = "2023"`):** Generated and bundled in
  `protoarc-wire` alongside `protoarc/path.proto` with extension `50402`
  (`[(protoarc.algebra) = ...]`), `AlgebraClass`, `BuiltinAlgebra`, `CustomAlgebraSpec`, and
  `CommittedMaskTree` (all 4 Protobuf `MapKey` types, bounded/open-ended `IndexRange`s, and
  guarded entries).
- **`CommittedMaskTree` (`protoarc-tree`):** `MaskTree::to_proto_arc` / `from_proto_arc` /
  `root_hash` and `RegionMask::to_proto_arc` / `from_proto_arc` / `root_hash` commit mask trees
  directly as content-addressed `ProtoArc`s with order-independent `TreeHash`.
- **Dense `u128` shallow-field fast path (`protoarc-tree`):** `RegionMask` accelerates
  `is_disjoint`, `is_subset`, `contains`, `union`, `intersect`, `difference`, and
  `symmetric_difference` over shallow whole-field masks (`1..=128`) in single-word bit ops,
  verified against all 5 oracle proof suites in `mask_tree_proof.rs`.
- **4-Class Algebra Traits & Tier 1/2 Engine (`protoarc-tree` + `protoarc-wire`):** Added
  `JoinSemilattice`, `Lattice`, native Tier 1 types (`MinU64`, `MaxU64`, `BitsetOr`,
  `CappedAddU64`, `AddI64Vec`), `MaskTree::join` / `leq` / `meet` / `support_region` /
  `add_region`, `GuardedMaskTree`, `extract_message_algebra_plan` (`50402`),
  `ProductAlgebraEngine`, `CustomAlgebraRegistry`, exhaustive `(a, b, c)` law verification
  (`verify_algebra_laws`), `fold_canonical`, and schema-driven `expand_positive_region`.

### Demand-Driven Hydration, Regional Holds & Three-Level Exposure Accounting
- **`HydrationDemand` & Partial Unpacking (`protoarc-tree::hydration`):** `MaskTree<i64>`
  refcounted demand tracker returning strictly `to_fetch` / `newly_cold` delta `RegionMask`s,
  paired with `hydrate_region` and `dehydrate_region` (zero redundant block reads, zero reads for
  excluded siblings).
- **Regional `Hold` Closure Projection (`protoarc-tree::hydration`):** `project_regional_hold`
  separates partial ancestor `spine_hashes` from GC-safe `held_subtree_roots` so GC can reclaim
  excluded sibling subtrees while keeping every held block intact.
- **Three-Level Exposure Accounting (`protoarc-tree::exposure`):** Level 1 `ExposureTracker`
  (`DisclosureStats` release caps + quasi-identifier combination suppression), Level 2
  `novel_region_for_value` (`TreeHash` novelty pruning), and Level 3 `diff_region_between_cuts` /
  `check_cross_cut_differencing` (cross-cut cohort differencing detection).

### MmapProtectedSlab / ProtectedSlabProvider Performance
- Single-`fsync` `PMWD` WAL metadata commits (eliminating per-commit `manifests.bin` rewrites),
  MVCC `born_seq` replacing duplicate `live_synced: Arc<HashSet<TreeHash>>`, and a bounded
  `1,024`-entry `ColdOrderedView` bucket decode cache (`26–59×` faster point reads, `3.3–10.8×`
  faster sync writes, `5.6–9.6×` faster 6-validator Commonware Multimmit Commit p50).

### Benchmarks
- Added Track 5 (`--track algebra`) to `bench/protoarc-05-suite` measuring all ProtoArc `0.6`
  primitives against direct baselines.

## [0.5.1] - 2026-12-23

### Crates.io Packaging & Release Hygiene
- **`protoarc-wire` standalone packaging:** Bundled `crates/protoarc-wire/proto/protoarc/path.proto`
  with an automatic `build.rs` local-first lookup and a byte-equality sync test against
  `proto/protoarc/path.proto`, enabling standalone `cargo publish` for all 8 workspace crates
  (`protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-codegen`, `protoarc-store-redb`,
  `protoarc-store-sqlite`, `protoarc-store-fjall`, `protoarc`).
- **Root crate `include` allowlist:** Anchored root `Cargo.toml` `include` patterns (`/README.md`,
  `/src/**`, `/tests/**`, `/examples/**`, etc.) so workspace benches, proofs, and scripts are
  excluded from the published `protoarc` `.crate` archive.
- **Packaging and metadata polish:** Aligned dev-dependency versions across store crates and updated
  `protoarc-codegen` description to 0.5.

### Post-Quantum zkVM Support: Open Magnetar (BinarySpartan RV64I, provable-120)
- Added Open Magnetar (provable-120, strict RV64I, standard-hash SHA-256 / SHA-384 PQ, non-hiding) alongside Lattice Jolt Akita and Lattice Jolt Whiteout (`akita,zk`) in [docs/protoarc-05-guide.md](docs/protoarc-05-guide.md) and [README.md](README.md), verified end-to-end against protoarc-rule 0.5.1 (no-std):
  - K = 4,096 single-entry disclosure: 765.7 ms (59.1x faster and 25.6x lower peak RSS than flat Protobuf at 45.2 s / 25.7 GiB; salted Radix16V1: 826.5 ms, 54.7x).
  - K = 256 federated OpenSAFELY cohort: 379.6 ms on O(1) context-ineligible (114.8x vs. monolithic flat, 5.23x vs. manual Flat 4-Plane Split), 687.7 ms on O(log_16 K) positive (63.3x vs. flat, 2.89x vs. Flat 4-Plane Split; SHA-384 ~128-bit quantum BHT: 1,211.9 ms), and 18.60 s on Omega(K) excluded (2.34x vs. monolithic flat).

## [0.5.0] - 2026-12-23

ProtoArc 0.5 introduces pluggable physical storage providers with Hold-based retention and
closed-index reclamation, speculative copy-on-write branching (`CasArena` + `EpochScope`),
`MmapProtectedSlab` v2 (`active.wal`, `PASG` global index, online `ReadGuard`-safe compaction),
lazy `MerkleMap` cold loading with cached-leaf dehydration, 1D ordered & 2D–4D Morton indexing
with verifiable range/box proofs, the generic `MaskTree<A>` + Möbius-inversion `RegionMask`
Boolean algebra, and four TLC-verified TLA+ safety models — while preserving 100% `v0.4` `PARC3`
root compatibility (`inline_bytes_threshold = 256, chunk_size = 4096, arity = 4`).

### Storage Providers, Holds & Durability
- **`StorageProvider` interface & shared conformance suite (`protoarc-tree`):** Unified
  `SnapshotView` (volatile Hold), `PublishedManifest` (`pinned_roots` + `delivery_roots` durable
  Holds), `ReadGuard` (`FrozenLeaf` / `RedbBlockGuard`), `SyncMode` (`Buffered` / `Synced`),
  `VerifyMode` (`TrustedMetadata` / `OnRead` / `FullScan`), closed-index `reclaim_unreachable`,
  and fail-closed `BlockWriter::try_retain`.
- **`MemProvider` (`protoarc-tree`, `#![forbid(unsafe_code)]`):** Reference in-memory provider
  with `Buffered`/`Synced` watermark simulation (`simulate_crash_reopen`) and closed-index GC.
- **`RedbProvider` (`crates/protoarc-store-redb`, `#![forbid(unsafe_code)]`):** Shadow-paged ACID
  COW B-tree provider with zero-copy `RedbBlockGuard`, single-transaction `BulkIngestWriter`, and
  native `OrderedReader` / `OrderedWriter`.
- **`SqliteProvider` (`crates/protoarc-store-sqlite`, `#![forbid(unsafe_code)]`):** Bundled
  SQLite WAL B-tree provider (`synchronous=FULL`, `fullfsync=ON`) with MVCC WAL snapshots,
  group commits, and native `OrderedReader` / `OrderedWriter`.
- **`FjallProvider` (`crates/protoarc-store-fjall`, `#![forbid(unsafe_code)]`):** Pure-Rust LSM
  provider (`PersistMode::SyncAll`) with zero-copy value guards, MVCC snapshots, and native
  `OrderedReader` / `OrderedWriter`.
- **`ProtectedSlabProvider` / `MmapProtectedSlab` v2 (`protoarc-tree`, feature `mmap-protected-slab`):**
  Renamed from `MmapSealedStore` / `SealedProvider` (with `#[deprecated]` aliases and `mmap-sealed`
  feature alias preserved for 0.5 compatibility). Adds `active.wal` crash-safe WAL, `PASG`
  `global.idx` fast reopen, online `ReadGuard`-safe slab compaction, and projected manifest export
  (`export_projected_manifest`).
- **Bounded-memory cross-provider `transfer` (`protoarc-tree`):** `export_manifests` and
  `export_manifests_into_bulk` stream missing DAG closures across independent providers with
  `contains_many` deduplication and atomic final manifest publication.
- **`AlgorithmId::KECCAK256` (`3`):** Added alongside `SHA-256` (`1`) and `BLAKE3` (`2`).

### Speculative Branching, Lazy MerkleMap, and Dehydration Optimizations
- **`CasArena`, `ForkHandle`, `PromotionPin`, and `EpochScope` (`protoarc-tree`):**
  Slab-backed speculative CAS arena with explicit `max_live_bytes` budget, atomic rollback on
  `CasError::BudgetExceeded`, fail-closed `CasError::MissingColdChild`, zero-allocation
  `BorrowedBlock` promotion into persistent `WriteTransaction`s, and $O(\text{slabs})$ round
  teardown via `EpochScope`.
- **Lazy `MerkleMap` cold loading (protoarc-tree):** `MapRoot::ColdRoot` +
  `MapTree::Cold(TreeHash)` defer `PA3X`/`PA3B` node reads until accessed (1 store read on
  `ProtoArc::from_cold_with`; O(log_16 N) reads on single-key `hydrate_path_with`), plus
  direct incremental `CasArena` map dehydration without temporary `MemStore` rewrites.
- **Cached-leaf dehydration short-circuit (protoarc-tree):**
  `ProtoNode::cached_leaf_digests_for(alg_id)` avoids re-hashing untouched chunked `Bytes`/`String`
  fields during dehydration, keeping partial-edit latency flat (~8.7–9.5 µs) across
  256 B – 64 KiB record sizes.
- **Direct `Persistent -> Radix16V1 ProtoNode` codegen (`protoarc-codegen`):** Eliminates
  intermediate wire encode/decode round-trips when materializing `Radix16V1` trees.

### Ordered & Multidimensional Indexing
- **1D `OrderedProtoMap` (`protoarc-tree`):** Canonical `PA3B`-backed ordered map (`u64`, `i64`,
  composite `(ts, seq)` keys) supporting range, prefix, predecessor/successor queries and
  verifiable `OrderedRangeProof`s.
- **2D–4D Morton (Z-order) maps (`protoarc-tree`):** `OrderedKey::from_morton` /
  `from_morton_with_tie`, bounded-range `query_morton_box`, `MortonQueryStats`, and verifiable
  `MortonBoxProof`s reusing canonical `PA3B` blocks and native `OrderedReader`s.
- **Transitive `SnapshotOrderedView` + `LayeredOrderedView` (`protoarc-tree`):** Composes
  in-memory speculative fork deltas transparently over either native `OrderedReader` B-trees
  (`Redb`, `SQLite`, `Fjall`) or lazy `ColdOrderedView` `PA3B` blocks (`ProtectedSlabProvider`,
  `MemProvider`), with blanket `SpatialIndexView<D>`.

### Mask Algebra and WatchSet
- **Generic `MaskTree<A>` (protoarc-tree):**
  Four-bucket structural field trie (`whole`, `indices`, coalesced `index_ranges`, `keys`) over
  `MaskAnnotation` (commutative monoid) and `MaskGroup` (abelian group: `i8`, `i64`, `isize`,
  `ZSet<T>`), with exact `add`, `subtract`, and region restriction (`intersect(&RegionMask)`,
  `difference(&RegionMask)`, `is_subset`, `is_disjoint`).
- **Canonical Möbius-inversion `RegionMask` (`MaskTree<i8>`):** Exact Boolean lattice
  (`union`, `intersect`, `difference`, `symmetric_difference`, `complement`, `is_subset`,
  `is_disjoint`, `contains`) with canonical single-index normalization across all mutation paths,
  verified exhaustively across all 65,536 pairs of a 256-region universe and 10,000 randomized
  oracle cases (`crates/protoarc-tree/tests/mask_tree_proof.rs`).
- **`WatchSet` refactored onto `MaskTree<ZSet<WatchId>>`:** Fixes missed ancestor whole-field
  replacement matches (`0` false negatives / `0` false positives across 2,000 randomized sequences).

### Formal Models, Documentation & Benchmarks
- **Four TLC-verified TLA+ specifications (`proofs/tla/`):**
  `ProtoArcStorageLifecycle.tla`, `ProtoArcCasArena.tla`, `ProtoArcSealedWalPasg.tla`, and
  `ProtoArcOrderedIndex.tla` — each paired with positive safety configs and negative bug-injection
  configs verified by TLC.
- **Developer Guide (`docs/protoarc-05-guide.md`):** Provider selection, Holds/reclamation,
  `transfer`, `CasArena`/`EpochScope`, and index modality selection guide.
- **Unified Benchmark & Conformance Suite (`bench/protoarc-05-suite` + `bench/protoarc-paper-bench`):**
  Canonical TOML configs (`canon_small.toml`, `canon_medium.toml`), 13-check Protobuf
  compatibility matrix + 4-engine tamper gate, matched 4,096-branch isolation vs. `Flat Clone`
  and `Bare HAMT (rpds)`, write-amplification vs. CPU crossover, edit complexity decomposition,
  $O(1)$ cut-depth invariance, $O(\log_{16} N)$ collection scaling, `Flat 4-Plane Split` cohort
  comparison, and `shared_parent` vs. `independent_parent` multi-thread `Arc` contention sweep.

### Deprecations & Compatibility Notes
- Workspace MSRV bumped from 1.88 to 1.90 (redb 4.3+, fjall 3.1, rusqlite 0.44).
- `MmapSealedStore` → `MmapProtectedSlab`, `SealedProvider` → `ProtectedSlabProvider`,
  `SealedStoreError::SealFailed` → `ProtectedSlabError::ProtectFailed`, and Cargo feature
  `mmap-sealed` → `mmap-protected-slab` (`#[deprecated]` compatibility aliases retained in 0.5.0).
- `MerkleMap::collect_entries()` panics if called on an unhydrated cold map; callers working on
  potentially cold maps should hydrate via `hydrate_all` or use `collect_entries_checked()`.
- `copy.bara.sky` updated to include `CHANGELOG.md` and `examples/**` in `PUBLIC_FILES`.

## [0.4.1] - 2026-12-19
- PoE hardening, Copybara public-mirror sync, and `PARC3 v2` (`Radix16V1`) paper ablations.

## [0.4.0] - 2026-12-18
- Initial `PARC3 v2` (`Radix16V1`), `PFD1` field deltas, planar cuts, `CutBoundDerivedIndex`,
  `EpochSaltKey`, and Lean 4 disclosure specification (`proofs/ProtoArcDisclosure.lean`).
