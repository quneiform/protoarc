---
kind: roadmap
roadmap: polyglot
bar: "Independent Rust REST, Zig JSON-RPC, C++ gRPC, and TypeScript processes share one read-only mmap ProtoArc slab zero-copy across JSON, YAML, TOML, protobuf wire, and compile-time CEL predicates via protoarc-c, leaving SQL/Arrow codecs, SaltedHash redaction, and multi-node replication out."
principles: [invest, spike, zero-copy-style]
approvers:
  roadmap: project-owner
  group: architecture-reviewer
  plan: implementer
  effort: implementer
competes_with: ""
steps:
  - id: yaml-toml-codecs
    work_item: codec
    group: ""
    gate: ""
    depends_on: []
    closes: [codec/E1.F1, codec/E1.F2]
    parallel_with: [cel-match-spike, mmap-reader-spike]
    parallel_because: "Disjoint crate write scopes (protoarc-codec vs protoarc-cel and protoarc-tree) with no shared input dependencies."
  - id: cel-match-spike
    work_item: cel
    group: ""
    gate: ""
    depends_on: []
    closes: [cel/E1.F1]
    parallel_with: [yaml-toml-codecs, mmap-reader-spike]
    parallel_because: "Disjoint crate write scopes (protoarc-cel vs protoarc-codec and protoarc-tree) with no shared input dependencies."
  - id: cel-match-macro
    work_item: cel
    group: ""
    gate: "cel-macro-boundary"
    depends_on: [cel-match-spike]
    closes: [cel/E1.F2]
    parallel_with: []
    parallel_because: ""
  - id: mmap-reader-spike
    work_item: tree
    group: ""
    gate: ""
    depends_on: []
    closes: [tree/E1.F1, tree/E1.F2]
    parallel_with: [yaml-toml-codecs, cel-match-spike]
    parallel_because: "Disjoint crate write scopes (protoarc-tree vs protoarc-codec and protoarc-cel) with no shared input dependencies."
  - id: c-slab-abi
    work_item: c-abi
    group: ""
    gate: "slab-commit-abi"
    depends_on: [mmap-reader-spike]
    closes: [c-abi/E1.F1, c-abi/E1.F2]
    parallel_with: [protoarc-rpc]
    parallel_because: "Disjoint crate write scopes (protoarc-c vs protoarc-rpc) and independent inputs once mmap-reader-spike and yaml-toml-codecs land."
  - id: polyglot-codegen
    work_item: codegen
    group: ""
    gate: ""
    depends_on: [c-slab-abi]
    closes: [codegen/E1.F1]
    parallel_with: [protoarc-rpc]
    parallel_because: "Disjoint crate write scopes (protoarc-build vs protoarc-rpc) and independent inputs."
  - id: protoarc-rpc
    work_item: rpc
    group: ""
    gate: "rpc-async-transport"
    depends_on: [yaml-toml-codecs]
    closes: [rpc/E1.F1, rpc/E1.F2]
    parallel_with: [c-slab-abi, polyglot-codegen]
    parallel_because: "Disjoint crate write scopes (protoarc-rpc vs protoarc-c and protoarc-build) and independent inputs."
  - id: zig-bridge
    work_item: bindings
    group: ""
    gate: "toolchain-zig"
    depends_on: [c-slab-abi, polyglot-codegen]
    closes: [bindings/E1.F1]
    parallel_with: [cpp-bridge, ts-ffi-spike]
    parallel_because: "Disjoint binding write scopes (bindings/zig vs bindings/cpp and bindings/ts) with no cross-binding dependencies."
  - id: cpp-bridge
    work_item: bindings
    group: ""
    gate: ""
    depends_on: [c-slab-abi, polyglot-codegen]
    closes: [bindings/E1.F2]
    parallel_with: [zig-bridge, ts-ffi-spike]
    parallel_because: "Disjoint binding write scopes (bindings/cpp vs bindings/zig and bindings/ts) with no cross-binding dependencies."
  - id: ts-ffi-spike
    work_item: bindings
    group: ""
    gate: ""
    depends_on: [c-slab-abi]
    closes: [bindings/E1.F3]
    parallel_with: [zig-bridge, cpp-bridge]
    parallel_because: "Disjoint binding write scopes (bindings/ts vs bindings/zig and bindings/cpp) with no cross-binding dependencies."
  - id: ts-bridge
    work_item: bindings
    group: ""
    gate: "ts-ffi-backend"
    depends_on: [c-slab-abi, polyglot-codegen, ts-ffi-spike]
    closes: [bindings/E1.F4]
    parallel_with: []
    parallel_because: ""
  - id: mmap-cache-demo
    work_item: rpc
    group: ""
    gate: "mmap-manifest-protocol"
    depends_on: [mmap-reader-spike, protoarc-rpc, zig-bridge, cpp-bridge, ts-bridge]
    closes: [rpc/E1.F3]
    parallel_with: []
    parallel_because: ""
  - id: polyglot-build
    work_item: build-infra
    group: ""
    gate: "toolchain-zig"
    depends_on: [c-slab-abi, polyglot-codegen, zig-bridge, cpp-bridge, ts-bridge, mmap-cache-demo]
    closes: [build-infra/E1.F1, build-infra/E1.F2]
    parallel_with: []
    parallel_because: ""
---

# Polyglot ProtoArc · Roadmap

Steps run in the order listed; a step runs alongside another only where its entry declares symmetric `parallel_with` and `parallel_because`. Each step maps 1-to-1 to one group (`E<n>`) in its `work_item`, planned in `work-items/<work_item>/proposed-<step_id>/plan.md` until it enters `Do` and claims the next free group number. See [the methodology README](../README.md) and [the technical architecture](architecture.md).

## Architecture Layers, Ownership & ABI Boundaries

| Component / Tier | Owns | Committed / Ordered By | Consumes |
|---|---|---|---|
| `protoarc-rule` (Core) | `#![no_std]` canonical tree-hash rules, `ProtoArcProfile` (`PARC3` v1), `ChunkTreeConfig`, `RedactionMode`, `NodeView<D>` | `TreeHash` (`SHA-256` / `BLAKE3`), `ProtoArcProfile` | Pure Rust `core`/`alloc` |
| `protoarc-tree` (`Core` + `MmapSealedReader`) | `ProtoArc`, `ProtoDraft`, `FieldDiff`, `TreeDesc` (`PATD` v2), `ColdView`, `MmapSealedStore`, planned `MmapSealedReader` | `TreeHash`, `slabs/<id>.idx` (`PASI` v1), `roots.manifest` | `protoarc-rule`, `memmap2`, `libc` |
| `protoarc-wire` (Core) | Canonical wire codec (`from_wire`, `to_wire_with_scheme`), `EncodingScheme`, `Mask`, `FrozenLeafExt` | `EncodingScheme` (`Exact`, `Canonical`, etc.) | `protoarc-rule`, `protoarc-tree`, `buffa` |
| `protoarc-codec` (**Roadmap Tier 1**) | Zero-`serde` streaming JSON/YAML/TOML scanners & encoders, `CodecId`, `SharedUtf8`, `FragmentCache`, `json_schema` | Canonical `TreeHash` parity across JSON/YAML/TOML | `protoarc-tree`, `buffa-descriptor` (`reflect`), `bytes` |
| `protoarc-cel` (**Roadmap Tier 1**) | `BuffaProtoRegistry`, `ProtoArcMessageValue`, `CelProgram`, `CelEvalCache`, planned `cel_match!` | Compile-time descriptor-checked CEL AST | `protoarc-tree`, `protoarc-wire`, `cel-core`, `buffa-descriptor` (`reflect`) |
| `protoarc-build` (**Roadmap Tier 1**) | Build-time `FileDescriptorSet` walkers emitting Rust `NodeView` + planned Zig/C++/TS wrappers | `FileDescriptorSet` + `PROTOARC_C_ABI_VERSION` | `buffa`, `buffa-descriptor` |
| `protoarc-rpc` (**Roadmap Tier 2**) | Sans-I/O `ProtoFramed`, `Grpc`, `JsonRpc` (MCP/ACP), `RestJson` + optional `std-server` + multi-process `mmap` demo | `(TreeHash, CodecId)` `FragmentCache` + HTTP `ETag` | `protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-codec`, `bytes` |
| `protoarc-c` (**Roadmap Tier 3**) | ABI v3 C11 surface (`include/protoarc_c.h`), `pa_slab_alloc`/`commit` c14n & seal, `pa_sealed_reader_*`, `PARC3`/`BLAKE3` | `PROTOARC_C_ABI_VERSION = 3u`, `ProtoArcProfile` | `protoarc-tree` (with `mmap-sealed` feature) |
| `bindings/{zig,cpp,ts}` (**Roadmap Tier 3**) | Idiomatic Zig `std.mem.Allocator`, C++17/20 RAII + `noexcept` guards, TypeScript N-API/FFI/WASM wrappers + MCP/ACP demos | `protoarc_c.h` ABI v3 + `protoarc-build` generated code | `libprotoarc_c.{a,dylib,so}` + `protoarc-build` outputs |
| `build-infra` (Orchestration) | `justfile`, `mise.toml`, `build.zig`, `pnpm` workspace wiring, and external build-system seam | Reproducible local/CI artifact contract | `Cargo.toml`, `zig`, `clang++`, `node`/`pnpm` |

## Basis

- **Baseline commit & workspace:** Branched from `feat/protoarc-codec` (`97a1fd2`, rebased atop `protoarc#29` `buffa-descriptor` migration; 12 workspace members, Rust edition `2024`, MSRV `1.88`).
- **Existing docs & fixtures:** Builds directly on `docs/CODECS.md`, `crates/protoarc-codec/fixtures/mcp_v1.proto`, `crates/protoarc-codec/fixtures/acp_v1.proto`, `crates/protoarc-c/include/protoarc_c.h` (`PROTOARC_C_ABI_VERSION = 2u`), and `crates/protoarc-tree/src/sealed.rs`.
- **Host environment realities (Darwin `arm64`):** `cargo 1.100.0`, `clang++ 21.0.0`, `node v22.14.0`, `pnpm 10.14.0`, `just 1.58.0`, `mise 2026.9.0`, and `bazel 9.3.3` are installed; `zig`, `bun`, `buck2`, `nix`, `protoc` (crates use `protoc-bin-vendored 3.3.0`), `node-gyp`, `tsc`, and system `grpc++`/`nghttp2` are absent, and `Cargo.lock` contains zero async/HTTP2/N-API crates (`tokio`, `hyper`, `h2`, `tonic`, `napi`).

## Steps

### `yaml-toml-codecs`

- **Work item:** `codec` | **Story:** [layer1-yaml-toml-codecs](stories/layer1-yaml-toml-codecs/story.md) | **Plan:** [proposed-yaml-toml-codecs/plan.md](../work-items/codec/proposed-yaml-toml-codecs/plan.md)
- **What it delivers:** Extends `protoarc-codec` with `#[non_exhaustive]` `CodecId::{Json, ProtoWire, Yaml, Toml}`, zero-`serde` streaming YAML 1.2 and TOML v1.0 scanners/writers (`typed_*` and `dynamic_*`), `ColdView`/`StoreBackedTree` streaming encoders, and `FragmentCache` true LRU eviction + singleflight miss-coalescing.
- **Verification bar:** Identical `TreeHash` across `json_to_dynamic_protoarc`, `yaml_to_dynamic_protoarc`, and `toml_to_dynamic_protoarc`; rejection of YAML aliases/cycles, YAML 1.1 `yes`/`no`, duplicate keys, and `NaN`/`Inf`; byte-for-byte typed round-trip on `fixtures/mcp_v1.proto` and `fixtures/acp_v1.proto`; `FragmentCache` `a.as_ptr() == b.as_ptr()` fan-out across all 4 codecs; `#![forbid(unsafe_code)]` and zero `serde` dependencies in `crates/protoarc-codec/Cargo.toml`.

### `cel-match-spike`

- **Work item:** `cel` | **Story:** [layer1-cel-match-spike](stories/layer1-cel-match-spike/story.md) | **Plan:** [proposed-cel-match-spike/plan.md](../work-items/cel/proposed-cel-match-spike/plan.md)
- **What it delivers:** Evaluates (a) a proc-macro crate `crates/protoarc-cel-macros` vs (b) `build.rs` descriptor codegen + `macro_rules!` for `cel_match!` compile-time CEL expression checking over `BuffaProtoRegistry` and `$OUT_DIR`/`CARGO_MANIFEST_DIR` descriptor paths.
- **Verification bar:** Recorded architectural finding resolving `cel-macro-boundary` with minimal prototype evidence covering compile-time error reporting, `$OUT_DIR` `CEL_EXPR_FDS` ergonomics, and offline sandboxed builds.

### `cel-match-macro`

- **Work item:** `cel` | **Story:** [layer1-cel-match](stories/layer1-cel-match/story.md) | **Plan:** [proposed-cel-match-macro/plan.md](../work-items/cel/proposed-cel-match-macro/plan.md)
- **What it delivers:** Implements `cel_match!(msg, schema_or_descriptor_ref, "expr" => arm, ...)` using the mechanism selected by `cel-match-spike`, type-checking CEL predicates at Rust compile time against `FileDescriptorProto` and evaluating via `ProtoArcMessageValue` / `NodeView`.
- **Verification bar:** Compile-fail tests (`trybuild` or `compile_fail` doctests) proving unknown fields, type mismatches, and non-bool arm predicates fail Rust compilation; runtime parity tests matching `CelProgram::eval` over `ProtoArcMessageValue`.

### `mmap-reader-spike`

- **Work item:** `tree` | **Story:** [layer2-mmap-reader-spike](stories/layer2-mmap-reader-spike/story.md) | **Plan:** [proposed-mmap-reader-spike/plan.md](../work-items/tree/proposed-mmap-reader-spike/plan.md)
- **What it delivers:** Resolves the three multi-process gaps in `crates/protoarc-tree/src/sealed.rs` (`LOCK_EX` exclusion at line 302, `load()` unindexed `.bin` cleanup at lines 756–770, and cross-process mapping of persisted `0444` `slabs/<id>.bin` when Linux uses `SlabBacking::Memfd`) and specifies `MmapSealedReader` plus the atomic `roots.manifest` publication protocol.
- **Verification bar:** Recorded design finding + prototype validation proving concurrent writer (`MmapSealedStore`) and independent read-only reader (`MmapSealedReader`) can map the same `0444` slab pages without `LOCK_EX` errors, without deleting active uncommitted `.bin` files, and with atomic root discovery across `roots.manifest` updates.

### `c-slab-abi`

- **Work item:** `c-abi` | **Story:** [layer3-c-slab-abi](stories/layer3-c-slab-abi/story.md) | **Plan:** [proposed-c-slab-abi/plan.md](../work-items/c-abi/proposed-c-slab-abi/plan.md)
- **What it delivers:** Advances `protoarc-c` to ABI v3 (`PROTOARC_C_ABI_VERSION = 3u`): parameterizes `ColdView` (`crates/protoarc-tree/src/chunk_view.rs:350-415, 512-718`) with `builtin_hasher` (`Sha256Alg`/`Blake3Alg`) and fixes `hash_arg` vs `desc_arg` ordering (`crates/protoarc-c/src/lib.rs:279-286, 421-423, 824, 1151`) to unlock `BLAKE3` (`PROTOARC_ALGORITHM_BLAKE3 = 2u`) and `ProtoArcProfile` (`PARC3`), adds `pa_slab_alloc`/`resize`/`free`/`pa_slab_commit` with canonicalization (`c14n`) + rollback poisoning + `O_RDONLY`/`0444` seal, adds `pa_sealed_reader_*` under a new `mmap-sealed` Cargo feature, and adds `protoarc_view_read_bytes_into` + cursor helpers for `PROTOARC_ERR_NOT_CONTIGUOUS`.
- **Verification bar:** Strict C11 (`-std=c11 -Wall -Wextra -Werror -pedantic`) tests in `protoarc-c-abi-test` covering `pa_slab_alloc`/`resize`/`free` -> `pa_slab_commit` (`PARC3`, `SHA256` + `BLAKE3`, `PlainHash` & `None`) -> rollback on invalid UTF-8/c14n -> `O_RDONLY`/`0444` seal -> `protoarc_view_open` (both `SHA256` and `BLAKE3` via parameterized `ColdView`) + `protoarc_view_read_bytes_into` + `pa_sealed_reader_*`.

### `polyglot-codegen`

- **Work item:** `codegen` | **Story:** [layer1-polyglot-codegen](stories/layer1-polyglot-codegen/story.md) | **Plan:** [proposed-polyglot-codegen/plan.md](../work-items/codegen/proposed-polyglot-codegen/plan.md)
- **What it delivers:** Extends `protoarc-build::Config` (preserving Rust `NodeView` and projected view APIs) with Zig, C++, and TypeScript emitters walking `FileDescriptorSet` to generate compile-time `ProtoarcPathStep` constants, typed accessors/setters over `protoarc-c` ABI v3, and `PROTOARC_ERR_NOT_CONTIGUOUS` fallback handling.
- **Verification bar:** Golden and round-trip compilation tests from `mcp_v1.proto` and `acp_v1.proto` descriptors compiling generated `.zig`, `.hpp`, and `.ts` modules and matching `TreeHash`, field values, and multi-leaf chunk reads against Rust `NodeView`.

### `protoarc-rpc`

- **Work item:** `rpc` | **Story:** [layer2-protoarc-rpc](stories/layer2-protoarc-rpc/story.md) | **Plan:** [proposed-protoarc-rpc/plan.md](../work-items/rpc/proposed-protoarc-rpc/plan.md)
- **What it delivers:** Creates `crates/protoarc-rpc` as a sans-I/O multi-protocol RPC framing library (`ProtoFramed`, `Grpc`, `JsonRpc` for MCP/ACP, `RestJson`) over `protoarc-codec` + `FragmentCache` + `protoarc-wire`, plus an optional feature-gated `std-server` TCP/HTTP1.1 adapter.
- **Verification bar:** Sans-I/O framing tests serving one `ProtoArc` + `FragmentCache` simultaneously across all 4 protocols; `ETag: "<alg>:<hex>"` and `If-None-Match` -> `304 Not Modified` short-circuit verification before node traversal; `Bytes::as_ptr()` pointer sharing across concurrent text/binary responses.

### `zig-bridge`

- **Work item:** `bindings` | **Story:** [layer3-zig-bridge](stories/layer3-zig-bridge/story.md) | **Plan:** [proposed-zig-bridge/plan.md](../work-items/bindings/proposed-zig-bridge/plan.md)
- **What it delivers:** Delivers `bindings/zig` (`build.zig` + `src/root.zig`) wrapping `pa_slab_alloc`/`resize`/`free`/`commit` as a `std.mem.Allocator` vtable, RAII `View`/`Draft`/`SealedReader` handles with `defer deinit()`, zero-copy `[]const u8` slices with `PROTOARC_ERR_NOT_CONTIGUOUS` fallback, and an `mcp_v1`/`acp_v1` demo.
- **Verification bar:** `zig build test` exercising `std.mem.Allocator` slab staging + `commit()` + `defer deinit()`, generated `mcp_v1.ToolResult` and `acp_v1.SessionUpdate` views, and identical `TreeHash` verification against Rust.

### `cpp-bridge`

- **Work item:** `bindings` | **Story:** [layer3-cpp-bridge](stories/layer3-cpp-bridge/story.md) | **Plan:** [proposed-cpp-bridge/plan.md](../work-items/bindings/proposed-cpp-bridge/plan.md)
- **What it delivers:** Delivers header-only C++17/20 RAII wrappers (`bindings/cpp/include/protoarc/protoarc.hpp`) over `protoarc_c.h` with `noexcept`-guarded callback trampolines, `std::string_view`/`std::span<const uint8_t>` zero-copy views, `SlabAllocator`, and an `mcp_v1`/`acp_v1` demo.
- **Verification bar:** `clang++ -std=c++20 -Wall -Wextra -Werror` test suite verifying exception-to-status callback isolation, RAII view/draft/slab lifetimes, generated `mcp_v1`/`acp_v1` typed views, and identical `TreeHash` parity with Rust.

### `ts-ffi-spike`

- **Work item:** `bindings` | **Story:** [layer3-ts-ffi-spike](stories/layer3-ts-ffi-spike/story.md) | **Plan:** [proposed-ts-ffi-spike/plan.md](../work-items/bindings/proposed-ts-ffi-spike/plan.md)
- **What it delivers:** Evaluates Node/Bun FFI (`koffi`/`bun:ffi`), C N-API addon (`napi_create_external_arraybuffer` pinned by `Arc<SlabPin>`), and WASM (`wasm32-unknown-unknown` + `wasm-bindgen`) across zero-copy `Uint8Array` views, `view.close()`-before-GC use-after-free prevention, direct `mmap` capability, and local toolchain availability (`node v22.14.0`, `pnpm 10.14.0`).
- **Verification bar:** Recorded architectural finding settling `ts-ffi-backend` with benchmark/GC-lifetime prototype evidence and concrete trade-off matrix.

### `ts-bridge`

- **Work item:** `bindings` | **Story:** [layer3-ts-bridge](stories/layer3-ts-bridge/story.md) | **Plan:** [proposed-ts-bridge/plan.md](../work-items/bindings/proposed-ts-bridge/plan.md)
- **What it delivers:** Implements `bindings/ts` using the backend selected by `ts-ffi-spike`, providing typed `mcp_v1`/`acp_v1` zero-copy `Uint8Array`/string views, `SlabCtx` staging/commit, `SealedReader` integration (where supported by the chosen backend), and an MCP/ACP demo.
- **Verification bar:** `node --test` (or selected runtime test runner) plus GC stress test closing views before garbage collection with zero UAF/segfaults, plus `mcp_v1`/`acp_v1` round-trip `TreeHash` parity with Rust.

### `mmap-cache-demo`

- **Work item:** `rpc` | **Story:** [layer2-mmap-cache-demo](stories/layer2-mmap-cache-demo/story.md) | **Plan:** [proposed-mmap-cache-demo/plan.md](../work-items/rpc/proposed-mmap-cache-demo/plan.md)
- **What it delivers:** Delivers the 5-process cross-process `mmap` caching demo: 1 writer (`MmapSealedStore` + `roots.manifest`) + 4 independent reader OS processes (Rust REST via `protoarc-rpc`, Zig JSON-RPC via `pa_sealed_reader_*`, C++ gRPC via `pa_sealed_reader_*`, TypeScript client exercising REST `ETag`/`304 Not Modified`, JSON-RPC, and gRPC).
- **Verification bar:** End-to-end orchestration test spawning all 5 OS processes, asserting `mprotect(PROT_WRITE) == EACCES` on sealed reader pages, verifying shared physical backing inode/pages across PIDs (`vmmap` / `/proc/<pid>/smaps`), and asserting `ETag` / `304 Not Modified` short-circuits and zero-copy payload parity across Rust, Zig, C++, and TypeScript.

### `polyglot-build`

- **Work item:** `build-infra` | **Story:** [polyglot-build-orchestration](stories/polyglot-build-orchestration/story.md) | **Plan:** [proposed-polyglot-build/plan.md](../work-items/build-infra/proposed-polyglot-build/plan.md)
- **What it delivers:** Wires `just` + `mise` + `cargo` + `zig build` + `clang++` + `pnpm` per [the build-system evaluation](build-system-eval.md), exposing single-command build/test/demo recipes and the stable artifact contract (`libprotoarc_c.{a,dylib,so}`, `protoarc_c.h`, generated binding paths) for external orchestrators.
- **Verification bar:** Fresh clean-room `just ci` / `just demo-mmap` execution preserving `cargo test --workspace --offline` and running Rust, C11, Zig, C++, and TypeScript suites against the pinned toolchain manifest.

## Open questions

| Id | Question | Current leaning |
|---|---|---|
| `cel-macro-boundary` | Should `cel_match!` ship as a separate `protoarc-cel-macros` proc-macro crate or via `build.rs` descriptor codegen + `macro_rules!`? | Lean toward `build.rs` + `macro_rules!` to preserve `protoarc-build`'s zero-proc-macro design and `$OUT_DIR` sandbox compatibility; settled by `cel-match-spike`. |
| `slab-commit-abi` | Should `pa_slab_commit` support multi-alloc arena tables inside the staging slab and expose a separate `pa_slab_commit_profiled` for multi-algorithm `PARC3` profiles? | Lean toward `pa_slab_commit(ctx, root_hash_out[32])` plus `pa_slab_commit_profiled`, supporting both single-leaf staging and canonical protobuf wire staging. |
| `rpc-async-transport` | Should `protoarc-rpc` remain sans-I/O + `std-server` (`std::net`) or pull `tokio`/`hyper`/`h2` into workspace `Cargo.lock`? | Lean toward sans-I/O core + `std-server` by default so `--offline` builds avoid new async transitive trees, keeping `async-http2` opt-in. |
| `toolchain-zig` | How are missing host toolchains (`zig`, `node-gyp`/`tsc`, optional `bun`) provisioned cleanly without breaking existing Rust `--offline` workflows? | Pin `zig` and `node`/`pnpm` in `mise.toml`; keep C++ gRPC demo self-contained over POSIX sockets + HTTP/2 framing (no Homebrew `grpc++`/`nghttp2`). |
| `ts-ffi-backend` | Which TypeScript binding architecture (`N-API`, `bun:ffi`/`koffi`, or `WASM`) best balances zero-copy `ArrayBuffer` lifetime safety and cross-process `mmap`? | Lean toward a C N-API addon (`napi_create_external_arraybuffer` pinned via `Arc<SlabPin>`) for Node.js + direct `mmap`; settled by `ts-ffi-spike`. |
| `mmap-manifest-protocol` | How do N separate reader processes discover newly sealed roots and `ProtoArcProfile` descriptors without `LOCK_EX` or `load()` cleanup conflicts? | Atomic temp-file + `fsync` + `rename` of `roots.manifest` paired with incremental `slabs/<id>.idx` scans in `MmapSealedReader`; settled by `mmap-reader-spike`. |

## Not in this roadmap

- **SQL, Arrow, or columnar adapters** mentioned as future Layer 2 extensions in `docs/CODECS.md` (deferred beyond this polyglot roadmap).
- **`RedactionMode::SaltedHash` implementation** (present as a reserved gap in `protoarc-rule`, out of scope for this bar).
- **Remote multi-node block replication / network block fetch** (the cross-process demo covers single-host shared-memory `mmap` + edge RPC fan-out only).
- **Automated external meta-build provider plugins** (only the generic stable artifact seam in `build-system-eval.md` is in scope here).
- **Adjacent follow-on architecture tracked in [architecture.md](architecture.md) §§6–8:** Name-based field path parsing (`slots[3].key` ↔ canonical `FieldPath`) + 4-rung projection/parity helpers (§6), `MultiRep` canonical-schema + transparent evictable-slab sidecars (§7), and the shared-store & boundary-copy benchmark matrix in `protoarc-bench` (§8).

## Changes to this order

| Date | Change | Reason |
|---|---|---|
| 2026-12-05 | Roadmap opened with 13 steps (3 spikes, 10 delivery steps) across 8 work items; `mmap-reader-spike` ordered ahead of `c-slab-abi`. | `c-slab-abi` defines `pa_sealed_reader_*` over `MmapSealedReader`, so placing `mmap-reader-spike` before `c-slab-abi` ensures every dependency points strictly backward in list order. |
| 2026-12-05 | Rebased atop `protoarc#29` (`buffa-descriptor` `reflect`) and added `architecture.md` §§6–8 (4-rung scaling ladder, `MultiRep` transparent sidecars with separate evictable slabs, and shared-store/boundary-copy benchmarks). | Aligns the polyglot architecture with Edition 2023 reflection, lossless rung promotion, multi-arithmetization sidecars, and host-boundary measurement criteria without expanding the 13-step polyglot bar. |
