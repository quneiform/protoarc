# Polyglot ProtoArc Technical Architecture & ABI Plan

This document specifies the Layer 1, Layer 2, and Layer 3 technical architecture, data-plane invariants, and ABI contracts for the `polyglot` roadmap (`docs/roadmap/polyglot/roadmap.md`). Every symbol, dependency, and constraint below is grounded in the baseline workspace at commit `97a1fd2` (`feat/protoarc-codec`, rebased atop `protoarc#29`).

---

## 1. Layer-Numbering Crosswalk (`docs/CODECS.md` vs. Polyglot Roadmap)

`docs/CODECS.md` (lines 5–12) numbers the full ProtoArc stack 1–4, whereas this polyglot roadmap groups the planned deliverables into three implementation tiers (`Layer 1`, `Layer 2`, `Layer 3`). The table below reconciles both numbering schemes so `docs/CODECS.md` stays untouched and unambiguous:

| `docs/CODECS.md` Layer | Polyglot Roadmap Tier | Workspace Crates / Packages | Scope in This Roadmap |
|---|---|---|---|
| **Layer 1: Core** (`protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-cel`, `protoarc-build`) & **Layer 2: Codecs** (`protoarc-codec`) | **Tier 1 (Data & Schema Plane)** | `protoarc-codec`, `protoarc-cel`, `protoarc-build` | YAML/TOML streaming codecs, `CodecId` `#[non_exhaustive]`, `ColdView` streaming, `FragmentCache` LRU + singleflight, `cel_match!`, Zig/C++/TS `protoarc-build` emitters (`protoarc-rule`/`wire` unchanged) |
| **Layer 3: Connections & Multi-RPC Transports** (+ `protoarc-tree` `mmap-sealed` reader) | **Tier 2 (RPC & Shared-Memory Caching Plane)** | `protoarc-rpc`, `protoarc-tree` (`MmapSealedReader`) | Sans-I/O `ProtoFramed`/`Grpc`/`JsonRpc`/`RestJson` over `FragmentCache`, `MmapSealedReader` + `roots.manifest`, 5-process cross-process `mmap` caching demo |
| **Layer 4: Cross-Language Manipulation & Slab Allocator Interface** | **Tier 3 (C-ABI & Language Bridges)** | `protoarc-c` (ABI v3), `bindings/zig`, `bindings/cpp`, `bindings/ts` | `PARC3`/`BLAKE3`, `pa_sealed_reader_*`, `pa_slab_alloc`/`resize`/`free`/`commit` c14n & seal, view cursor/copy helpers, idiomatic Zig/C++/TS bridges + MCP/ACP demos |

---

## 2. Verified Workspace & Toolchain Baseline

- **Workspace:** 12 members (`.`, `protoarc-c`, `protoarc-c-abi-test`, `protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-codec`, `protoarc-build`, `protoarc-bench`, `protoarc-cel`, `protoarc-prost`, `protoarc-sim`), Rust edition `2024`, MSRV `1.88`, `resolver = "3"`.
- **Pinned offline dependencies (`Cargo.lock`):** `blake3 1.8`, `buffa 0.9.2`, `buffa-descriptor 0.9.2` (`reflect`, Edition 2023 feature resolution via `protoarc#29`), `buffa-types 0.9.2`, `bytes 1`, `cel-core 0.5.1`, `libc 0.2`, `memmap2 0.9`, `sha2 0.11`, `thiserror 2`, `buffa-build 0.9.2`, `protoc-bin-vendored 3.3.0`, `cc 1`. There are **zero** async/HTTP2/N-API crates (`tokio`, `hyper`, `h2`, `tonic`, `napi`) in `Cargo.lock`.
- **Local host environment (Darwin `arm64`):** `rustc`/`cargo` `1.100.0` (with `1.88` installed), Apple `clang`/`clang++` `21.0.0`, `node` `v22.14.0`, `pnpm` `10.14.0`, `just` `1.58.0`, `mise` `2026.9.0`, `bazel` `9.3.3`. Missing from host: `zig`, `bun`, `buck2`, `nix`, `protoc` (crates use `protoc-bin-vendored`), `cmake`, `node-gyp`, `tsc`, and Homebrew `grpc++`/`nghttp2`.

---

## 3. Tier 1 — Data & Schema Plane (`protoarc-codec`, `protoarc-cel`, `protoarc-build`)

### 3.1 `crates/protoarc-codec`: YAML & TOML Streaming Codecs, Cold Streaming, `FragmentCache`

**Invariants preserved:** `#![forbid(unsafe_code)]`, zero `serde` / `serde_yaml` / `toml` DOM dependencies, `DEFAULT_MAX_DEPTH = 64`, `SharedUtf8(Bytes)` zero-copy string sharing, and byte-for-byte parity on `fixtures/mcp_v1.proto` and `fixtures/acp_v1.proto`.

1. **`CodecId` Evolution & Semver:**
   - Extend `CodecId` (`crates/protoarc-codec/src/lib.rs:62`) to `CodecId::{Json, ProtoWire, Yaml, Toml}` and mark it `#[non_exhaustive]`.
   - Document the breaking `match` migration for external callers when transitioning from exhaustive `CodecId` to `#[non_exhaustive]`.
2. **YAML 1.2 Streaming (`yaml_scanner` + `typed_yaml` + `dynamic_yaml`):**
   - Hand-written streaming lexer/parser over `&[u8]` validated UTF-8, borrowing unescaped plain scalars as `Cow<'a, str>` directly into `ProtoNode` / `FieldValue`.
   - **Strict YAML 1.2 Core Schema subset:**
     - Booleans are `true`/`false` only (reject or treat YAML 1.1 `yes`/`no`/`on`/`off` as plain strings per YAML 1.2 core schema—never coerce to `bool`).
     - Reject YAML anchors (`&`) and aliases (`*`) with `CodecError::Unsupported` to guarantee acyclic, linear-time parsing and prevent expansion DoS.
     - Reject custom tags (`!tag`), multi-document streams (`---` beyond optional leading header), non-string map keys in dynamic `Struct` mode, and duplicate map keys (`CodecError`).
     - Enforce `DEFAULT_MAX_DEPTH` across nested block/flow mappings and sequences.
   - **Canonical `TreeHash` parity:** Because `ProtoNode` stores map entries in sorted `BTreeMap` order, semantically identical JSON and YAML documents in dynamic (`google.protobuf.Value`/`Struct`/`ListValue`) and typed (`MessageDescriptor`) modes produce identical `TreeHash` digests.
3. **TOML v1.0 Streaming (`toml_scanner` + `typed_toml` + `dynamic_toml`):**
   - Hand-written streaming scanner over UTF-8 `&[u8]` supporting `[table]`, `[[array_of_tables]]`, dotted keys, inline tables, and basic/literal/multiline strings (`Cow<'a, str>` for unescaped literal/basic slices).
   - **Edge-case policy:**
     - Reject duplicate keys and conflicting table re-definitions with typed `CodecError`.
     - Map heterogeneous TOML arrays cleanly into `google.protobuf.ListValue` in dynamic mode; enforce element type checking against field descriptors in typed mode.
     - **`NaN` / `Inf` policy:** In dynamic `google.protobuf.Value` mode and strict JSON-parity mode, reject `nan`/`inf`/`-inf` floats unless explicitly mapped to `StringValue` or rejected per `google.protobuf.Value` JSON parity rules (documented as configurable or strict-error default in `CodecError::Unsupported`).
     - **Datetime policy (`OffsetDateTime` / `LocalDateTime` / `LocalDate` / `LocalTime`):** In typed mode, encode into `google.protobuf.Timestamp` (when field type is `.google.protobuf.Timestamp` and offset is present) or RFC 3339 `string` fields; in dynamic mode, emit canonical RFC 3339 strings or reject local-only times when strict JSON parity is requested (exact toggle tracked in `codec/E1.F1`).
     - Enforce identical `TreeHash` with JSON/YAML for shared object/array/scalar types.
4. **Cold-Tree Streaming (`ColdView` / `StoreBackedTree`) & `FragmentCache`:**
   - Today `protoarc_to_json` and `dynamic_protoarc_to_json` operate only on in-memory `&ProtoArc` (`ProtoNode`). Add a streaming encoder path over `ColdView<'_, R>` (or `StoreBackedTree`) that pulls node/collection chunks lazily through `ChunkReader`, enabling `protoarc-rpc` and `MmapSealedReader` servers to emit JSON/YAML/TOML without hydrating entire trees on the heap.
   - Replace `FragmentCache`'s `BTreeMap::keys().next()` eviction (`crates/protoarc-codec/src/lib.rs:185`, which evicts the lexicographically smallest `TreeHash`) with true bounded LRU eviction (`O(1)` doubly-linked or indexed-slot LRU inside `RwLock` / sharded map) and add singleflight miss-coalescing keyed by `(TreeHash, CodecId)` so concurrent cache misses encode each subtree once.

### 3.2 `crates/protoarc-cel`: `cel_match!` Compile-Time CEL

- **Target surface:**
  ```rust
  cel_match!(msg, schema_or_descriptor_ref,
      "msg.is_error == false && msg.duration_ms < 500" => HandlerResult::Fast,
      "msg.tool_name.startsWith('mcp.')" => HandlerResult::Mcp,
      _ => HandlerResult::Other,
  )
  ```
- **Compile-time semantics:** Each arm string literal is parsed via `cel_core::Env` and type-checked against the target message's `FileDescriptorProto` via `BuffaProtoRegistry` during Rust compilation. Unknown field names, invalid member accesses, type mismatches, and non-`bool` arm expressions fail Rust compilation. Valid arms lower to runtime `ProtoArcMessageValue` / `NodeView` evaluation (with short-circuit first-match semantics).
- **Crate boundary kept open to `cel-match-spike`:**
  - **Option A (`crates/protoarc-cel-macros` proc-macro):** Reads `.fds` bytes via path relative to `CARGO_MANIFEST_DIR` at macro expansion time. Clean call-site ergonomics, but proc-macros cannot read `$OUT_DIR` paths unless passed literally or generated via helper macros, and adds a proc-macro crate to the workspace.
  - **Option B (`build.rs` codegen + `macro_rules!`):** Preserves `protoarc-build`'s `"Zero proc-macros"` philosophy, works natively with `$OUT_DIR`-generated `CEL_EXPR_FDS` and sandboxed `--offline` builds, and generates pre-checked AST constants or typed Rust matchers during `build.rs`.
  - `cel-match-macro` remains gated on `cel-match-spike`'s finding (`cel-macro-boundary`).

### 3.3 `crates/protoarc-build`: Polyglot Codegen (Zig, C++, TypeScript)

- **Preserved Rust API:** `Config::generate_to_string`, `Config::compile`, `Config::generate_projected_views_to_string`, and `Config::compile_projected_views` remain unchanged.
- **New Target Emitters:** Extend `Config` (or add `TargetLang::{Rust, Zig, Cpp, TypeScript}` / `generate_<lang>_to_string`) walking the already-indexed `FileDescriptorSet` structures (`MsgEntry`, `MapEntrySpec`, nested `EnumDescriptorProto`, `field_has_explicit_presence`, `field_is_required_scalar`):
  - **Emitted artifacts per message:**
    - Compile-time `ProtoarcPathStep` constants / path builders for every field and nested message.
    - Typed read-only view structs/classes wrapping `ProtoarcView*` (`protoarc_view_get_scalar`, `protoarc_view_get_bytes`, `protoarc_view_get_len`, `protoarc_view_get_hash`).
    - Typed draft builders wrapping `ProtoarcDraft*` (`protoarc_draft_set_*`, `protoarc_draft_push`, `protoarc_draft_remove`, `protoarc_draft_finish_diff`).
  - **Multi-leaf `bytes`/`string` (`PROTOARC_ERR_NOT_CONTIGUOUS`):** `protoarc_view_get_bytes` returns `PROTOARC_ERR_NOT_CONTIGUOUS` when a chunked value spans multiple leaves (`protoarc_c.h:267`). Generated Zig, C++, and TypeScript wrappers MUST implement:
    1. **Zero-copy fast path:** Return borrowed slice/view (`[]const u8`, `std::string_view`, `Uint8Array`) directly from `ProtoarcSlice` when `protoarc_view_get_bytes` returns `PROTOARC_OK`.
    2. **Fallback copy path:** When `PROTOARC_ERR_NOT_CONTIGUOUS` occurs, query `protoarc_view_get_len` and copy the logical slice via `protoarc_view_read_bytes_into` (or `ProtoarcAllocator`) into a caller-owned buffer.

---

## 4. Tier 2 — RPC & Shared-Memory Caching Plane (`protoarc-rpc`, `MmapSealedReader`)

### 4.1 `crates/protoarc-rpc`: Sans-I/O Multi-Protocol Framing & Optional Adapter

- **Core sans-I/O crate:** Depends only on `protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-codec`, `bytes`, and `thiserror` (`#![forbid(unsafe_code)]`). Produces and consumes `Bytes` frames over an immutable `ProtoArc` + shared `FragmentCache` with zero async runtime lock-in.
- **Transport adapter boundary (`rpc-async-transport`):**
  - Default feature set includes a minimal `std-server` adapter over `std::net::TcpListener` capable of HTTP/1.1 REST + JSON-RPC + length-prefixed `ProtoFramed`, requiring zero new external crates in `Cargo.lock`.
  - Full HTTP/2 (`tokio`/`hyper`/`h2`/`tonic`) stays an optional deferred feature unless explicitly approved for offline vendoring.
- **Four protocol bridges sharing one `ProtoArc` + `FragmentCache`:**
  1. **`ProtoFramed`:** Length-prefixed canonical protobuf wire frames via `to_wire_with_scheme` / `root_from_wire`, sharing `CodecId::ProtoWire` `Bytes`.
  2. **`Grpc`:** 5-byte gRPC length-prefixed message frame (`compressed: u8` + big-endian `u32` length + `ProtoWire` bytes) plus gRPC trailer status codes (`grpc-status`, `grpc-message`), sharing `CodecId::ProtoWire` `Bytes`.
  3. **`JsonRpc`:** JSON-RPC 2.0 request/response/error envelope codec supporting **MCP** (`mcp.v1.ToolResult`) and **ACP** (`acp.v1.SessionUpdate`), streaming directly via `protoarc-codec` and sharing `CodecId::Json` `Bytes`.
  4. **`RestJson`:** HTTP REST codec deriving strong `ETag: "<alg>:<hex>"` headers directly from root/subtree `TreeHash`:
     - Evaluates `If-None-Match` **before** touching `ProtoNode` or calling `FragmentCache::get_or_encode`, returning `304 Not Modified` in O(1) when the ETag matches.
     - Performs `Accept` content negotiation across `application/json` (`CodecId::Json`), `application/yaml` (`CodecId::Yaml`), `application/toml` (`CodecId::Toml`), and `application/x-protobuf` (`CodecId::ProtoWire`).

### 4.2 `MmapSealedReader` & Writer Root-Manifest Protocol (`protoarc-tree`, `mmap-sealed`)

Inspecting `crates/protoarc-tree/src/sealed.rs` reveals **three concrete blockers** preventing separate OS processes from sharing a `MmapSealedStore` directory:

1. **Exclusive lock (`sealed.rs:302`):** `MmapSealedStore::open_with` calls `libc::flock(LOCK_EX | LOCK_NB)` on `dir/lock`, failing any second opener with `SealedStoreError::Locked`.
2. **Uncommitted slab deletion (`sealed.rs:756-770`):** `MmapSealedStore::load()` deletes any `.bin` file lacking an `.idx` and any `.idx.tmp` file. An active writer may be filling a new `.bin` or writing `.idx.tmp` concurrently; an independent reader MUST NEVER execute cleanup.
3. **Linux `SlabBacking::Memfd` unshared descriptors (`sealed.rs:135-138, 545-575`):** `SlabBacking::Memfd` is the Linux default and opens `/proc/self/fd/<fd>` inside the writer process, while also persisting `0444` `slabs/<id>.bin` to disk. Separate OS reader processes cannot open another process's unshared `memfd` via `/proc/self/fd/<fd>`. Therefore, `MmapSealedReader` on **both** macOS and Linux MUST map the persisted `0444` `slabs/<id>.bin` files via `O_RDONLY` `mmap(PROT_READ)` after verifying the corresponding `slabs/<id>.idx` (`PASI` v1) exists.

**Planned `MmapSealedReader` design (validated by `mmap-reader-spike`):**
- Opens `dir` read-only with **no** `LOCK_EX` and **no** directory mutation/cleanup.
- Scans `slabs/<id>.idx` (`PASI` v1, written via temp-file + `fsync` + atomic `rename` in `sealed.rs:686-696`) incrementally on `refresh()` without unmapping existing `Arc<SlabPin>` entries so live `FrozenLeaf` / `ProtoarcSlice` pointers remain valid across refreshes.
- Maps each newly discovered committed `slabs/<id>.bin` (`0444`) with `O_RDONLY` `mmap(PROT_READ)`.
- **Writer Root-Manifest Protocol (`roots.manifest`):**
  - Writer atomically publishes `(seq: u64, profile: ProtoArcProfile [PARC3], roots: TreeHash[])` by writing `roots.manifest.tmp`, calling `fsync`, and `rename`ing over `roots.manifest` (plus directory `fsync`).
  - Independent reader processes poll/watch `roots.manifest`, read `seq` and the newest `TreeHash` + `ProtoArcProfile`, call `MmapSealedReader::refresh()`, and open `ColdView` / `ProtoarcView` against the newly sealed `PROT_READ` slab pages.

### 4.3 Multi-Tier Cross-Process `mmap` Caching Server Demo

1 writer + 4 independent OS processes sharing the exact same physical RAM pages (verified via `vmmap` on macOS / `/proc/<pid>/smaps` on Linux and `mprotect(PROT_WRITE) == EACCES` checks):

1. **Writer Process (Rust):** Holds `MmapSealedStore` (`LOCK_EX`), ingests/forks MCP `mcp.v1.ToolResult` and ACP `acp.v1.SessionUpdate` trees, seals slabs, and atomically updates `roots.manifest`.
2. **Reader 1 — Rust REST Edge (`protoarc-rpc`):** Runs `MmapSealedReader` + `FragmentCache` + `RestJson` over `std-server`, serving `ETag: "<alg>:<hex>"` / `304 Not Modified` and JSON/YAML/TOML negotiation.
3. **Reader 2 — Zig JSON-RPC Edge (`bindings/zig`):** Embeds `libprotoarc_c` (`pa_sealed_reader_*`) + `protoarc-build`-generated Zig `ProtoarcView` accessors + Zig JSON-RPC 2.0 streaming serializer (no `protoarc-codec` dependency in `protoarc-c`).
4. **Reader 3 — C++ gRPC Edge (`bindings/cpp`):** Embeds `libprotoarc_c` (`pa_sealed_reader_*`) + `bindings/cpp` RAII views + `protoarc-build`-generated C++ field readers + self-contained C++ HTTP/2/TCP 5-byte gRPC framer (avoiding missing system `grpc++`/`nghttp2`).
5. **Reader 4 / Client — TypeScript (`bindings/ts`):** Exercises REST (`ETag`/`304`), JSON-RPC, and gRPC endpoints and inspects shared slab slices directly through `bindings/ts` (where supported by the backend selected in `ts-ffi-spike`).

---

## 5. Tier 3 — C-ABI & Language Bridges (`protoarc-c`, `bindings/{zig,cpp,ts}`)

### 5.1 `crates/protoarc-c`: ABI v3 (`PROTOARC_C_ABI_VERSION = 3u`)

**Invariants preserved:** `#![deny(unsafe_op_in_unsafe_fn)]`, `catch_unwind` panic guard returning `PROTOARC_ERR_INTERNAL`, ABI v2 `ProtoarcPathStep` 64-byte `_Static_assert`s, and strict C11 header checks (`-std=c11 -Wall -Wextra -Werror -pedantic` in `protoarc-c-abi-test`). Add Cargo feature `mmap-sealed = ["protoarc-tree/mmap-sealed"]` in `crates/protoarc-c/Cargo.toml`.

1. **Fix SHA-256 Hardcoding (`protoarc-c` & `protoarc-tree` `ColdView`) and Unlock `BLAKE3` / `ProtoArcProfile` (`PARC3`):**
   - **Existing `protoarc-c` gap (`crates/protoarc-c/src/lib.rs:279-286, 421-423, 572-573, 1136-1138`):** `hash_arg` currently hardcodes `TreeHash::sha256(arr)` and runs *before* `desc_arg`, while `desc_arg` rejects any algorithm other than `AlgorithmId::SHA256`. Similarly, `protoarc_draft_new` (`lib.rs:824`) and `protoarc_fork` (`lib.rs:1151-1154`) hardcode `&SHA256`.
   - **Existing `ColdView` gap (`crates/protoarc-tree/src/chunk_view.rs:350-352, 358, 398, 407, 512, 548, 564, 595, 647, 676, 713-718`):** `protoarc_view_open` (`lib.rs:578`) delegates directly to `ColdView::open`, which currently rejects `desc.algorithm != AlgorithmId::SHA256` with `ViewError::UnsupportedAlgorithm(desc.algorithm)` and hardcodes `&SHA256` in `open`, `hasher`, `load_child`, `list_element`, `hidden_chunk`, `get_bytes`, `value_len`, and `value_hash` (including `hash_bytes_leaf` / `hash_string_leaf`).
   - **Fix across both crates:**
     - In `crates/protoarc-tree/src/chunk_view.rs`, add `builtin_hasher(alg: AlgorithmId) -> Result<&'static dyn HasherAlg, ViewError>` dispatching `AlgorithmId::SHA256 => &SHA256` (`Sha256Alg`) and `AlgorithmId::BLAKE3 => &BLAKE3` (`Blake3Alg`), and replace every hardcoded `SHA256` / `hash_{bytes,string}_leaf` reference inside `ColdView` (`open`, `hasher`, `load_child`, `list_element`, `hidden_chunk`, `get_bytes`, `value_len`, `value_hash`) with `self.hasher()`.
     - In `crates/protoarc-c/src/lib.rs`, decode `desc_arg` *before* `hash_arg`, parameterize `hash_arg(ptr, desc.algorithm)` (`SHA256` or `BLAKE3`), replace `&SHA256` in `protoarc_draft_new` and `protoarc_fork` using the view/descriptor `HasherAlg` (`view.cold().hasher()` / `builtin_hasher(desc.algorithm)`), and define `#define PROTOARC_ALGORITHM_BLAKE3 2u` in `include/protoarc_c.h`.
     - Expose `protoarc_profile_encode` / `protoarc_profile_decode` for `ProtoArcProfile` (`PARC3` v1, up to 8 sorted unique algorithms + `algorithm_set_digest`).
2. **Multi-Process Reader C-ABI (`pa_sealed_reader_*`, gated on `mmap-sealed`):**
   - `int32_t pa_sealed_reader_open(const char* dir_path, ProtoarcSealedReader** out_reader);`
   - `int32_t pa_sealed_reader_refresh(ProtoarcSealedReader* reader);`
   - `ProtoarcChunkReader pa_sealed_reader_chunk_reader(ProtoarcSealedReader* reader);` (lends `ProtoarcSlice` pointers directly into shared `PROT_READ` slab mappings; slices remain valid across refreshes while `reader` is open).
   - `int32_t pa_sealed_reader_roots(ProtoarcSealedReader* reader, ...);` (reads latest `roots.manifest` `seq`, `PARC3` profile, and root hashes).
   - `void pa_sealed_reader_close(ProtoarcSealedReader* reader);`
3. **Slab Allocator & Canonical Commit C-ABI (`pa_slab_*`):**
   - **Context lifecycle:**
     - `int32_t pa_slab_ctx_new(const uint8_t* profile_ptr, size_t profile_len, const ProtoarcChunkStore* store_opt, ProtoarcSlabCtx** out_ctx);` (when `store_opt` is NULL, uses an internal backing slab/mem store or explicit sealed output directory API).
     - `void pa_slab_ctx_free(ProtoarcSlabCtx* ctx);`
     - `int32_t pa_slab_reset(ProtoarcSlabCtx* ctx);` (clears failed/poisoned state and resets staging arena).
   - **Writable staging allocation (backing Zig `std.mem.Allocator`):**
     - `uint8_t* pa_slab_alloc(ProtoarcSlabCtx* ctx, size_t len, size_t align);` (returns aligned writable pointer inside the unsealed staging mapping, tracking `(offset, len, align)` in an arena table).
     - `uint8_t* pa_slab_resize(ProtoarcSlabCtx* ctx, uint8_t* ptr, size_t old_len, size_t new_len);` (in-place grow/shrink for the tail allocation or reallocation inside the staging slab, returning NULL if resize cannot satisfy alignment/capacity).
     - `void pa_slab_free(ProtoarcSlabCtx* ctx, uint8_t* ptr, size_t len);` (reclaims tail/tracked slot inside the staging slab; NULL accepted).
   - **Staging payload modes before commit:**
     - **Leaf mode (`pa_slab_set_leaf_kind`):** Marks the primary staged slice (`bytes` or UTF-8 `string`); `commit()` validates UTF-8 (for strings), splits via `ChunkTreeConfig` (`inline_bytes_threshold`, `chunk_size`, `arity`), hashes under `ProtoArcProfile`, and seals.
     - **Message wire mode (`pa_slab_set_schema`):** Caller writes canonical or uncanonical protobuf wire bytes (or `FieldDiff` bytes) into a `pa_slab_alloc` buffer; `commit()` parses and enforces **canonicalization (`c14n`)** against `ProtoArcProfile` (`ChunkTreeConfig`, `RedactionMode::{None, PlainHash}`, ascending field numbers, minimal varints, exact float bit patterns, UTF-8 string validation, sorted `BTreeMap` map entries, 4-ary list collections when `len > 16`), computes all profile roots, and commits blocks.
   - **Commit, rollback/poisoning, and read-only sealing:**
     - `int32_t pa_slab_commit(ProtoarcSlabCtx* ctx, uint8_t root_hash_out[32]);` (primary profile algorithm) and `int32_t pa_slab_commit_profiled(ProtoarcSlabCtx* ctx, const ProtoarcSlice* payload_opt, uint8_t* roots_out, size_t roots_cap, size_t* roots_len_out);`.
     - **Failure & poisoning invariant:** If UTF-8 validation, wire decoding, or `c14n` fails, `pa_slab_commit` writes **nothing** to the committed slab index, returns a negative `PROTOARC_ERR_*` code, and marks `ctx` poisoned (subsequent `pa_slab_alloc`/`commit` calls fail until `pa_slab_reset(ctx)` rolls back the staging arena).
     - **Sealing invariant:** On success, `commit()` flushes, unmaps the writable staging mapping, sets permissions `0444` (`chmod 0444`), reopens `O_RDONLY`, and remaps `PROT_READ` (matching `MmapSealedStore::seal`), invalidating all staging cursors so stale writable pointers cannot exist or mutate sealed pages.
4. **View Read & Cursor Helpers (Handling `PROTOARC_ERR_NOT_CONTIGUOUS`):**
   - `int32_t protoarc_view_read_bytes_into(ProtoarcView* view, ProtoarcPath path, uint8_t* out_buf, size_t out_cap, size_t* out_len);` (plus `ProtoarcAllocator` variant) to copy logical multi-leaf `bytes`/`string` values cleanly when `protoarc_view_get_bytes` returns `PROTOARC_ERR_NOT_CONTIGUOUS`.
   - Cursor helpers (`protoarc_view_field_iter_*`, `protoarc_view_list_iter_*`, `protoarc_view_map_iter_*`) so generated Zig/C++/TS wrappers can enumerate dynamic or repeated fields without guessing keys.

### 5.2 `bindings/zig`

- **Layout:** `bindings/zig/build.zig`, `bindings/zig/src/root.zig`, `bindings/zig/examples/mcp_acp_demo.zig`.
- **`std.mem.Allocator` vtable:** Wraps `ProtoarcSlabCtx` (`pa_slab_alloc`, `pa_slab_resize`, `pa_slab_free`) into a compliant `std.mem.Allocator` (`alloc`, `resize`, `remap`, `free`). Callers build payloads or wire buffers directly using Zig standard library containers/writers over the slab allocator, then call `try slab.commit()` -> `[32]u8`.
- **RAII & Zero-Copy Slices:** `View`, `Draft`, and `SealedReader` structs wrap opaque pointers with `defer view.deinit()`, expose `[]const u8` borrowed slices directly from `ProtoarcSlice`, and automatically invoke `protoarc_view_read_bytes_into` into a caller-supplied `Allocator` on `PROTOARC_ERR_NOT_CONTIGUOUS`.
- **Demo:** Exercises `mcp_v1.ToolResult` and `acp_v1.SessionUpdate` generated code from `protoarc-build`, verifying identical `TreeHash` against Rust.

### 5.3 `bindings/cpp`

- **Layout:** `bindings/cpp/include/protoarc/protoarc.hpp` (header-only C++17/20), `bindings/cpp/tests/`, `bindings/cpp/examples/mcp_acp_demo.cpp`.
- **Exception-safe callbacks:** Per `protoarc_c.h` lines 23–26, any C++ exception escaping `read_chunk`, `put_chunk`, or `alloc` across Rust FFI frames is undefined behavior. All C++ trampolines are marked `noexcept` and wrap user functors in `try { ... } catch (...) { return {nullptr, 0}; / return -1; }`.
- **RAII & Zero-Copy Views:** `protoarc::View`, `protoarc::Draft`, `protoarc::SlabCtx`, and `protoarc::SealedReader` use move-only `std::unique_ptr` custom deleters; string/byte reads return `std::string_view` / `std::span<const uint8_t>` directly from `ProtoarcSlice`, with a `std::vector<uint8_t>` fallback helper for `PROTOARC_ERR_NOT_CONTIGUOUS`.
- **Demo:** Exercises generated `mcp_v1` / `acp_v1` C++ views and `SlabCtx` c14n commit against `clang++ -std=c++20 -Wall -Wextra -Werror`.

### 5.4 `bindings/ts` (Spiked by `ts-ffi-spike`, Delivered by `ts-bridge`)

- **Evaluation Matrix (settled by `ts-ffi-spike`):**

| Criterion | C N-API Addon (`node-gyp` / `cmake-js` / `clang++`) | Node/Bun FFI (`koffi` / `bun:ffi`) | WASM (`wasm32-unknown-unknown` + `wasm-bindgen`) |
|---|---|---|---|
| **Zero-copy slab slices** | Yes (`napi_create_external_arraybuffer` pointing directly into `PROT_READ` slab) | Partial (`bun:ffi` `toArrayBuffer` zero-copy; `koffi` copies small buffers or needs pointer wrappers) | **No** — must copy chunks across WASM linear memory boundary |
| **Lifetime / UAF safety (`view.close()` before JS GC)** | Safe when external `ArrayBuffer` finalizer holds an `Arc<SlabPin>` / view refcount clone so `view.close()` drops the handle without unmapping live JS slices | Fragile — manual buffer invalidation or wrapper refcounting required in JS | Safe (linear memory owned by WASM), at the cost of copying |
| **Cross-process `mmap` (`pa_sealed_reader_*`)** | **Yes** — native OS `mmap` in host process | **Yes** — native OS `mmap` in host process | **No** — WASI/browser sandbox cannot `mmap` host `0444` files |
| **Local host toolchain (`node v22.14.0`, `pnpm 10.14.0`)** | Compiles directly against Node headers + `clang++` (or `node-gyp` via `pnpm` devDep) | `bun` absent on host; `koffi` needs npm install | Requires `wasm32-unknown-unknown` target + `wasm-bindgen` (not installed) |

- **Critical Lifetime Invariant (N-API / FFI):** A JS caller may invoke `view.close()` while a `Uint8Array` backed by an external `ArrayBuffer` is still reachable until V8 GC runs. `bindings/ts` MUST tie every external `ArrayBuffer`'s C finalizer (`napi_finalize`) to an `Arc<SlabPin>` (or refcounted `ProtoarcView` backing handle) so the underlying `mmap` remains valid until **both** `view.close()` and all live JS `ArrayBuffer` finalizers have completed.
- **Demo:** Exercises typed `mcp_v1.ToolResult` and `acp_v1.SessionUpdate` views, `SlabCtx` staging/commit, and GC-before/after-`close()` lifetime stress tests.

---

## 6. Light-to-Heavy Scaling Ladder (Generic → Dynamic → Typed → Generated)

ProtoArc supports four progressive integration rungs over the **same** schema and v3 commitment root so callers can start lightweight and promote hot paths without changing schemas, canonical roots, or observable field paths:

| Rung | ProtoArc Surface | Build Step | When to Use |
|---|---|---|---|
| **Generic** | `protoarc-cel` (CEL expressions over `DescriptorPool` / `ProtoArcMessageValue`) and dynamic `protoarc-codec` | None | Data-driven predicates, rules, and layout/config descriptors |
| **Dynamic** | `protoarc-wire` + `buffa-descriptor` (`features = ["reflect"]`) | Compile consumer only | Exploring logic that needs code without maintaining generated types; host owns descriptor reflection and hands computations plain protobuf wire bytes so guests never link `protoarc-wire` (JSON/YAML/TOML stay edge codecs in `protoarc-codec`, not calling conventions) |
| **Typed** | `buffa-build` generated structs hashed through `ProtoArc` / `protoarc-wire` | Type codegen | Long-lived logic where misspelled fields and type mismatches must fail at compile time |
| **Generated** | `protoarc-build` zero-reflection `NodeView` + `ProjectedView` (including `#![no_std]` zkVM guests from `protoarc#26`) | `protoarc-build` codegen | Call overhead matters, or the target guest cannot afford reflection |

> **Checked-in generated code is an exception, not a rung:** Pinning the build artifact digest avoids stale checked-in copies; committing generated source is reserved for target builds that cannot invoke the generator.

### Remaining ProtoArc Seams for Lossless Rung Promotion

1. **Name-based field path parsing & formatting (`protoarc-wire::descriptor_path`):** `descriptor_path` currently parses and resolves numbered `PathElement`s (`acme.Order#3[*]`). Adding `parse_named_field_path(pool, desc, "slots[3].key") -> Result<FieldPath, PathError>` and `format_named_field_path(pool, desc, &path) -> Result<String, PathError>` guarantees that Dynamic-rung string paths and Typed/Generated-rung path accessors resolve to the exact same canonical `protoarc.FieldPath`.
2. **Host-side projection bundle builder (`protoarc-wire` / `protoarc-build`):** Given a `ProtoArc` + `ProjectedViewSpec` (or `FieldMask`), emit the pruned/projected block bundle that a generated `#![no_std]` `ProjectedView` verifies against the root hash, plus a 4-rung parity test asserting identical roots, values, and canonical paths across Generic, Dynamic, Typed, and Generated rungs.

---

## 7. Multi-Representation (`MultiRep`) & Transparent Sidecars

Applications such as EVM/ZK provers, multi-backend arithmetic pipelines, and shadow-mode differential testers often need **multiple simultaneous representations** of the same logical value (e.g., canonical big-endian 32-byte `bytes` for SHA-256/Keccak, `4×u64` limbs for native/RISC-V arithmetic, prime-field elements for BN254/Goldilocks/BabyBear, or an arbitrary-precision `BigInt` oracle) without fracturing state roots or coupling `protoarc-rule` to any proving backend.

### 7.1 Canonical Representation (`crep`) as the Schema, Sidecar Variants with Hints

- **`crep` = the proto message (one canonical form per schema):** Every logical type commits to **one** canonical representation (`crep`) in the primary `ProtoArc` tree—the protobuf message *is* the canonical form. `protoarc-rule` stays 100% backend-agnostic: adding, removing, or changing a sidecar representation never alters canonical v3 roots. A consumer that wants a different canonical encoding defines a different protobuf message (ordinary schema versioning, never per-consumer canonical overrides).
- **Sidecar variants, hints & star-topology invariants:** Alternate representations are encoded as root-preserving sidecar variants anchored to `(canonical_leaf_digest, rep_tag)` (or `(FieldPath, rep_tag)`), keeping a strict star topology (`rep_A <-> crep <-> rep_B`, $O(N)$ derivations and checks instead of $O(N^2)$):
  - **Reusable `MultiRep` wrapper:** Fixes its canonical field type once (for example 32-byte big-endian `bytes` for `MultiRepU256`) and varies only its declared sidecars (`limbs_u64x4`, `goldilocks_limbs`, `bn254_fr`, `shadow_bigint`). Lossy derived forms (such as fixed-point approximations that do not round-trip) declare themselves lossy explicitly.
  - **Sidecar-to-sidecar shortcuts:** Permitted strictly as optimizations that MUST produce the exact same result as going through `crep`, verified by a parity test.
  - **Operations:** An operation names the single representation it operates in (avoiding `form × form × operation` blowup).
  - **Hints:** Metadata hints (encoding tag, eager vs. lazy materialization, equivalence-check mode) affect cost/scheduling only and MUST NEVER change observable results.
  - **Testing budget (`4 + N`, not `4 × N`):** Test rung parity (§6) on the canonical form only, and test each sidecar against the canonical form on a single rung.
- **Soundness boundary:** Inside a verifier or zkVM guest, the canonical `crep` leaf hash is the committed anchor; any sidecar variant is untrusted witness advice constrained once against the canonical leaf and then reused by digest/lookup.

### 7.2 Independent Lifecycle: Separate Evictable Slab & Independent Update Cut

- **Separate evictable slab:** Sidecar blocks MUST be able to live in a **dedicated `BlockStore` / `MmapSealedStore` slab** separate from canonical state storage. Dropping, compacting, or evicting the sidecar slab never touches canonical durability or pins canonical slabs; evicted sidecars are deterministically re-derived from `(canonical_leaf_digest, rep_tag)` on demand.
- **Incremental `FieldPath` fan-out on an independent cut/stream:** Because edits to a canonical `ProtoArc` arrive as `FieldPath`-addressed `FieldDiff`s, a host or runtime can route sidecar updates onto a **separate update cut / async stream** (never blocking the hot canonical commit path) and update only the exact sidecar leaves whose paths were touched, leaving untouched siblings `Arc`-shared.

### 7.3 Transparent Sidecars as a Non-Destructive Delta Lens

- Enabling a transparent sidecar (e.g., a shadow `BigInt` oracle, alternate arithmetization, provenance/bounds tagger, or rung-parity evaluator) never perturbs canonical roots or normal execution.
- Instead of binary pass/fail aborts on every intermediate mutation (where transient unnormalized limbs, lazy carries, or mid-transaction slack are expected), a sidecar acts like a **drop guard / boundary delta lens**: at cut, drop, or settlement boundaries, diffing the sidecar tree against the base or expected tree produces a structured `FieldDiff` showing *what changed*, *on which `FieldPath`s*, and *whether transient drift reconverged*.

---

## 8. Shared-Store & Boundary-Copy Benchmark Matrix (`protoarc-bench`)

To ground host-architecture and ABI decisions in reproducible numbers (using identical fixtures and verifying equivalent reads on every run), `protoarc-bench` should include two comparative measurement suites:

1. **Two Live Cuts Over Shared Storage (1 Shared Host vs. 2 OS Processes):**
   - Compares two live cuts/readers inside one shared host (`MmapSealedStore` / in-process `BlockStore`) against two separate OS processes (`MmapSealedStore` + `MmapSealedReader`).
   - Reports resident memory (RSS), peak memory, cold-open latency, and total bytes read from storage.
   - Exercises an edit, drops one cut/handle, and runs compaction while the second still holds a pinned cut—measuring how much page sharing survives normal mutation and whether a pinned cut retains more storage than expected.
2. **Boundary Copy Accounting (Inline Wire vs. Cut-Scoped Chunks vs. Shared-Handle Path):**
   - Compares inline protobuf wire encoding, cut-scoped `ColdView`/`protoarc-c` chunk access, and a shared-handle/slab path on the same dataset.
   - Counts bytes copied separately for **(a) projection**, **(b) handoff**, and **(c) first access** across both a **sparse masked read** and a **full read**, verifying whether a zero-copy handoff still incurs its dominant cost in projection or first access.
3. **Canonical-Interchange + Sidecar Access Cost (`MultiRep` §7):**
   - Measures reading a canonical 32-byte big-endian `bytes` leaf through a `4×u64` limbs sidecar (warm sidecar slab hit vs. cold re-derivation after sidecar slab eviction) against native limbs, ensuring the canonical-interchange + evictable-sidecar path stays fast enough that callers are not tempted to make limbs canonical.
