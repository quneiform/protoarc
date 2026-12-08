# Polyglot ProtoArc Build-System Evaluation & Orchestrator Seam

This evaluation compares four build and orchestration architectures for building and testing ProtoArc across Rust, C11, Zig, C++17/20, and TypeScript, recommends an immediate setup, and defines the **Rust Core Sealed-Build Zero-Leakage Invariant** plus a **Generic External Orchestrator Seam**. Every finding is grounded directly in the inspected `protoarc` workspace at commit `845f1e6` (`feat/protoarc-codec`) and the verified local host environment.

---

## 1. Grounded Workspace & Host Toolchain Baseline

### 1.1 Workspace Manifests & Dependency Graph

- **Root `Cargo.toml`:** `resolver = "3"`, `version = "0.2.0"`, `edition = "2024"`, `rust-version = "1.88"`, `license = "Apache-2.0"`.
- **Workspace Members (12):** `.` (`protoarc`), `crates/protoarc-c`, `crates/protoarc-c/abi-test` (`protoarc-c-abi-test`), `crates/protoarc-rule`, `crates/protoarc-tree`, `crates/protoarc-wire`, `crates/protoarc-codec`, `crates/protoarc-build`, `crates/protoarc-bench`, `crates/protoarc-cel`, `crates/protoarc-prost`, `crates/protoarc-sim` (`default-members` excludes `protoarc-sim`).
- **Build-time Native Dependencies (`Cargo.toml` / `Cargo.lock`):**
  - `protoc-bin-vendored = "3.3.0"` + `buffa-build = "0.9.2"` in `crates/protoarc-wire/Cargo.toml` and `crates/protoarc-cel/Cargo.toml` (`[build-dependencies]`), and in `crates/protoarc-build/Cargo.toml` (`[dev-dependencies]`). Both `protoarc-wire/build.rs` and `protoarc-cel/build.rs` compile `.proto` fixtures offline using the vendored `protoc` binary.
  - `cc = "1"` in `crates/protoarc-c/abi-test/Cargo.toml` (`[build-dependencies]`), compiling `c/a3_fork.c`, `c/collections.c`, and `c/plain_hash.c` with `-std=c11 -Wall -Wextra -Werror -pedantic` against `crates/protoarc-c/include/protoarc_c.h`.
  - `crates/protoarc-c/Cargo.toml` declares `crate-type = ["rlib", "staticlib", "cdylib"]` and depends solely on `protoarc-tree`.
- **Offline `Cargo.lock` Footprint:** Pins `blake3 1.8`, `buffa 0.9.2`, `buffa-descriptor 0.9.2`, `buffa-reflect 0.9.2` (`dynamic`), `buffa-types 0.9.2`, `bytes 1`, `cel-core 0.5.1`, `libc 0.2`, `memmap2 0.9`, `sha2 0.11`, and `thiserror 2`. Notably, `Cargo.lock` contains **zero** async, HTTP/2, or N-API crates (`tokio`, `hyper`, `h2`, `tonic`, `napi` are all absent offline).

### 1.2 Verified Host Toolchain Inventory (Darwin `arm64`, macOS)

| Category | Verified Installed | Verified Absent on Host |
|---|---|---|
| **Rust** | `cargo 1.100.0`, `rustc 1.100.0` (rustup also has `1.88`, `1.88.0`, `1.90`–`1.100.0`, `stable`, `nightly`) | `cargo-zigbuild`, `wasm-pack`, `cbindgen` |
| **C / C++** | Apple `clang` / `clang++ 21.0.0` (C11, C++17, C++20) | `cmake`, `ninja`, `pkg-config`, system `protoc`, Homebrew `grpc++` / `libnghttp2` / `protobuf` |
| **Zig** | *(none)* | `zig` |
| **JS / TS** | `node v22.14.0` (via `mise`), `npm 10.9.2`, `pnpm 10.14.0` / `10.11.0` | `bun`, `deno`, `tsc` (global), `node-gyp`, `cmake-js`, `napi` CLI |
| **Meta-build / Task** | `just 1.58.0`, `mise 2026.9.0`, `bazel 9.3.3` (via bazelisk), `python3 3.14.5` | `buck2`, `reindeer`, `nix` |

**Immediate toolchain consequences:**
1. Rust core crates already build and pass completely offline (`cargo test --workspace --offline`, `cargo test -p protoarc-tree --features mmap-sealed --offline`, `cargo test -p protoarc --features mmap --offline`) using `protoc-bin-vendored 3.3.0` and Apple `clang`.
2. Any polyglot workflow invoking `zig` or TypeScript tooling (`tsc`, `node-gyp`, or `koffi`/`napi` headers) must explicitly provision `zig` (via `mise`) and JS devDependencies (via `pnpm`), while keeping C++ compilation self-contained against Apple `clang++ 21.0.0` + POSIX sockets (no Homebrew `grpc++` or `nghttp2`).

---

## 2. Candidate Evaluation Matrix

We evaluate four concrete orchestration architectures capable of building Rust crates, `libprotoarc_c.{a,dylib,so}`, Zig (`bindings/zig`), C++ (`bindings/cpp`), TypeScript (`bindings/ts`), and the 5-process cross-process `mmap` demo:

1. **Option 1 — Native Toolchains (`cargo` + `zig build` + `clang++` + `pnpm`) orchestrated by `just` + `mise`**
2. **Option 2 — `Bazel` (Bzlmod `9.3.3` + `rules_rust` + `rules_cc` + `rules_zig` + `aspect_rules_ts`)**
3. **Option 3 — `Buck2` (`prelude` + `reindeer`)**
4. **Option 4 — `Nix` (`flakes` + `crane` / `naersk`)**

| Criterion | 1. `just` + `mise` + Native Tools (**Recommended**) | 2. `Bazel` (Bzlmod `9.3.3`) | 3. `Buck2` + `reindeer` | 4. `Nix` Flakes + `crane` |
|---|---|---|---|---|
| **Hermeticity** | **Toolchain-pinned, host-SYSROOT:** `mise.toml` pins exact `rust`, `zig`, `node`, `pnpm`, `just` versions; Cargo uses `Cargo.lock --offline` and `pnpm-lock.yaml`; C++ links host Apple `clang++ 21.0.0` / system libc. | **High in sandbox, complex on macOS:** Action sandboxing is strong once rules download toolchains, but Apple `clang++` SDK discovery (`apple_cc_configure`) and `zig` toolchains require custom Bzlmod extensions. | **High once configured, steep bootstrap:** Requires generating `BUCK` targets from `Cargo.toml` via `reindeer` and writing custom Zig/TS rules. | **Highest (bit-reproducible store):** Full input-addressed / flake-pinned closure for Rust, Zig, Clang, and Node, including system headers. |
| **Rust Edition `2024`, MSRV `1.88`, `resolver = "3"`, `protoc-bin-vendored`** | **100% Native:** `cargo` executes `Cargo.toml` directly with zero translation layer. `edition = "2024"`, `resolver = "3"`, `protoc-bin-vendored 3.3.0`, and `cc = 1` work out of the box `--offline`. | **Friction-prone:** `rules_rust` `crate_universe` must re-evaluate `Cargo.lock` (`resolver = "3"`, `edition = "2024"`) into Bazel `BUILD` files; `protoc-bin-vendored` inside `build.rs` frequently hits Bazel sandbox path / executable-bit quirks on macOS. | **High friction:** `reindeer` lags Cargo `edition = "2024"` / `resolver = "3"` features and needs manual `fixups.toml` for `buffa-build` + `protoc-bin-vendored` and `protoarc-c-abi-test`'s `cc` script. | **Moderate friction:** `crane` handles `edition = "2024"` via nixpkgs rust overlay, but `protoc-bin-vendored` downloads/extracts prebuilt binaries that fail dynamic-linker checks on NixOS without `patchelf` / `PROTOC` env override. |
| **Incremental Caching** | **Per-ecosystem incremental:** Cargo `target/`, Zig `.zig-cache/`, `ccache`/object incremental builds, and `pnpm` store are all fast locally; orchestrated via file mtimes / `just` recipes. | **Best remote/CAS caching:** Content-addressed action cache across all 4 languages once `BUILD.bazel` files are maintained. | **Fast remote/local action cache:** Sub-millisecond graph invalidation, once rules exist. | **Coarse derivation caching:** Nix caches per-derivation (whole crate or workspace build), making inner-loop edits slower than `cargo check` / `zig build`. |
| **IDE / Developer Experience** | **Best-in-class:** `rust-analyzer`, `zls`, `clangd` (`compile_commands.json`), and TypeScript language server work directly on `Cargo.toml`, `build.zig`, and `tsconfig.json` with zero generated project files. | **Degraded:** `rust-project.json` generation, `hedron_compile_commands`, and Bazel-generated TS paths add sync lag and dual-build divergence with `cargo test`. | **Weak on macOS:** Requires `buck2` + `reindeer` (neither installed on host) and generated `rust-project.json`. | **Heavy shell barrier:** Developers must install Nix and enter `nix develop`; slow inner-loop iteration unless paired with `cargo`/`just` anyway. |
| **CI Setup Cost & Host Readiness** | **Minimal:** `just 1.58.0`, `mise 2026.9.0`, `cargo 1.100.0`, `clang++ 21.0.0`, `node 22.14.0`, and `pnpm 10.14.0` are **already installed** on the host. Only `zig` (via `mise`) and `pnpm install` are needed. | **High:** Even though `bazel 9.3.3` is installed, authoring and maintaining `MODULE.bazel` + `BUILD.bazel` across `rules_rust`, `rules_cc`, `rules_zig`, and `aspect_rules_ts` plus `crate_universe` offline mirrors duplicates `Cargo.toml`. | **Very high:** `buck2` and `reindeer` are not installed on the host and require bootstrapping custom prelude rules. | **Very high:** `nix` is not installed on the host, macOS Darwin sandboxing + `protoc-bin-vendored` requires bespoke overrides, and dual-maintaining flake derivations diverges from `Cargo.toml`. |
| **Cross-Language Artifact Wiring** | **Simple & explicit:** `cargo build -p protoarc-c` emits `target/<profile>/libprotoarc_c.{a,dylib,so}`; `build.zig`, `clang++`, and `bindings/ts` link directly against that path + `crates/protoarc-c/include/protoarc_c.h`. | **Unified graph, high boilerplate:** `rust_static_library` / `cc_import` wires headers/libs hermetically inside Bazel, at the cost of maintaining parallel target graphs alongside `Cargo.toml` and `build.zig`. | **Unified graph, high boilerplate:** Same parallel-graph burden as Bazel without pre-existing ecosystem maturity for Zig + N-API. | **Derivation inputs:** Passes `protoarc-c` output store path via `PROTOARC_C_LIB_DIR`, which works cleanly for release packaging but poorly for fast local edits. |

---

## 3. Recommendation: `just` + `mise` Over Native Toolchains

**Decision:** Adopt **Option 1 (`just` + `mise` wrapping `cargo`, `zig build`, `clang++`, and `pnpm`)** for immediate use in `protoarc`.

### Concrete Justification

1. **Zero Friction with Cargo Edition `2024`, `resolver = "3"`, and `protoc-bin-vendored 3.3.0`:**
   ProtoArc's Rust workspace already compiles cleanly offline (`cargo test --workspace --offline`) with `edition = "2024"`, MSRV `1.88`, `protoc-bin-vendored 3.3.0`, and `cc = 1`. Introducing Bazel `crate_universe` or Buck2 `reindeer` creates an ongoing maintenance tax whenever crates, features (`mmap`, `mmap-sealed`), or `build.rs` descriptor emitters change—without improving Rust build correctness.
2. **Matches Already-Installed Host Tooling:**
   The local Darwin `arm64` host already has `just 1.58.0`, `mise 2026.9.0`, `cargo 1.100.0`, `clang++ 21.0.0`, `node 22.14.0`, and `pnpm 10.14.0`. The only missing compiler (`zig`) can be pinned in `mise.toml` (`mise install zig`), and TypeScript/N-API devDependencies (`typescript`, `node-addon-api` / `node-gyp` if selected by `ts-ffi-spike`) install cleanly via `pnpm` without modifying `Cargo.lock`.
3. **First-Class Native Idioms in Each Binding Package:**
   Each language binding keeps its ecosystem-standard build definition (`bindings/zig/build.zig`, `bindings/cpp` header-only + `clang++ -std=c++20`, `bindings/ts/package.json` + `tsconfig.json`), so external consumers of Zig, C++, or TypeScript bindings do not have to install Bazel, Buck2, or Nix just to consume `libprotoarc_c` + `protoarc_c.h`.
4. **Clear Path to Remote Caching Later (Without Dual-Graph Lock-In Now):**
   If future CI scale demands cross-language remote CAS caching, Bazel (`9.3.3` is present on host) can wrap the **Generic External Orchestrator Seam** (§5) later—without forcing `Cargo.toml` or Rust developers to depend on Bazel.

---

## 4. Rust Core Sealed-Build Zero-Leakage Invariant

This invariant is **non-negotiable** regardless of which polyglot orchestrator builds `bindings/{zig,cpp,ts}` or runs the 5-process demo:

> **Invariant:** All Rust core crates—`protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-codec`, `protoarc-build`, `protoarc-c` (plus `protoarc-cel` and planned `protoarc-rpc`, as well as `protoarc` and `protoarc-c-abi-test`)—MUST remain buildable and testable completely sealed using `cargo build --offline` / `cargo test --offline` alone, **without** requiring `bazel`, `just`, `mise`, `zig`, `node`, or `pnpm` on the host machine.

### Enforceable Rules Preserving Zero Leakage

1. **No polyglot tool invocations inside `build.rs`:**
   No Rust crate's `build.rs` may shell out to `just`, `mise`, `zig`, `clang++` directly outside `cc`, `node`, `pnpm`, `tsc`, or `bazel`. Existing `build.rs` scripts are strictly bounded to Rust/`protoc-bin-vendored` (`protoarc-wire`, `protoarc-cel`) and standard C11 `cc` compilation (`protoarc-c-abi-test`).
2. **Polyglot codegen stays library-invoked, not `build.rs`-coupled to downstream compilers:**
   `protoarc-build` generates `.zig`, `.hpp`, and `.ts` source files as deterministic UTF-8 text from `FileDescriptorSet` inputs. Testing `protoarc-build` via `cargo test --offline` asserts descriptor walks and golden output text without requiring `zig`, `node`, or `pnpm` to execute inside `cargo test` (compiler-in-the-loop binding tests live in `bindings/{zig,cpp,ts}` and are driven by `just`).
3. **Downstream sealed Rust builds never inherit a second build system:**
   Any downstream Rust workspace or sealed builder consuming `protoarc`, `protoarc-codec`, `protoarc-c`, or `protoarc-rpc` depends strictly on Cargo (`Cargo.toml` + `Cargo.lock` + C11 `cc` for `protoarc-c-abi-test`). Root `justfile`, `mise.toml`, `bindings/`, and any future demo scripts are excluded from Rust crate packages and never referenced by `Cargo.toml`.
4. **`Cargo.lock` remains lean:**
   Layer 1–3 polyglot orchestration (`just`, `mise`, `pnpm`, `zig`) must never force async runtimes (`tokio`/`hyper`/`h2`) or JS FFI crates (`napi`) into core Rust `Cargo.toml` dependencies. Even the Node/N-API addon (if selected by `ts-ffi-spike`) links against `libprotoarc_c` + `protoarc_c.h` from C/C++ rather than pulling `napi-rs` crates into `protoarc-c`.

---

## 5. Generic External Orchestrator Seam

To allow **any** external build orchestrator (whether `just` + `mise`, CI matrix pipelines, or a sealed Cargo-capable meta-builder) to compose ProtoArc's Rust core with external language toolchains without leaking orchestrator assumptions into Cargo, `protoarc` defines the following stable artifact contract:

### 5.1 Stable Artifact Contract

| Artifact / Interface | Producer Command | Canonical Path / Output | Consumer |
|---|---|---|---|
| **Static C-ABI library** | `cargo build -p protoarc-c [--features mmap-sealed] [--release] --offline` | `target/<profile>/libprotoarc_c.a` | `bindings/zig` (`build.zig`), `bindings/cpp`, C11 hosts |
| **Shared C-ABI library** | `cargo build -p protoarc-c [--features mmap-sealed] [--release] --offline` | `target/<profile>/libprotoarc_c.dylib` (macOS) / `libprotoarc_c.so` (Linux) | Dynamic FFI / N-API addons (`bindings/ts`), runtime-loaded plugins |
| **C11 ABI Header** | Checked-in canonical header | `crates/protoarc-c/include/protoarc_c.h` (`PROTOARC_C_ABI_VERSION`) | All C, Zig (`@cImport`), C++, and N-API bridges |
| **Rust ABI Self-Test** | `cargo test -p protoarc-c-abi-test [--features ...] --offline` | Compiles C11 fixtures via `cc = 1` with `-std=c11 -Wall -Wextra -Werror -pedantic` | CI gate before any polyglot bridge tests run |
| **Descriptor Codegen CLI / Library** | `protoarc-build` API (or an optional `protoarc-codegen` helper binary invoked explicitly by `just`) | Deterministic output files written to caller-specified `--out-dir` (e.g. `bindings/{zig,cpp,ts}/generated/` or `$OUT_DIR`), never mutating tracked Rust crate `src/` | `bindings/zig`, `bindings/cpp`, `bindings/ts` |
| **Layer 2 Demo Daemons** | `cargo build -p protoarc-rpc --features std-server,mmap-sealed --offline` | `target/<profile>/protoarc-mmap-writer`, `target/<profile>/protoarc-rest-reader` (or example binaries) | 5-process cross-process `mmap` demo |

### 5.2 Cargo Feature Matrix & Offline Vendoring Contract

External orchestrators invoke Cargo using strictly bounded feature flags and offline flags (`--offline --locked` / `--frozen`):

| Crate / Package | Feature Matrix | External Orchestrator Notes |
|---|---|---|
| `protoarc-rule` | `default = ["alloc"]`, `alloc`, `sim-canaries` | Pure `#![no_std]` Rust; zero native tool dependencies. |
| `protoarc-tree` | `default = []`, `mmap`, `mmap-sealed` (`mmap` + `libc`) | `mmap-sealed` enables `MmapSealedStore` and planned `MmapSealedReader`. |
| `protoarc-wire` | `default = []`, `mmap` | `build.rs` runs `protoc-bin-vendored 3.3.0`; works 100% offline. |
| `protoarc-codec` | `default = []` | `#![forbid(unsafe_code)]`; zero `serde`, zero `build.rs`. |
| `protoarc-build` | `default = []` | `#![forbid(unsafe_code)]`; `protoc-bin-vendored` only in `[dev-dependencies]`. |
| `protoarc-cel` | `default = []` | `build.rs` compiles `cel_expr` via `protoc-bin-vendored 3.3.0`; works 100% offline. |
| `protoarc-c` | `default = []`, planned `mmap-sealed` (`protoarc-tree/mmap-sealed`) | Exposes `rlib`, `staticlib`, and `cdylib`; external orchestrators link `libprotoarc_c` against `protoarc_c.h` and verify `protoarc_abi_version() == PROTOARC_C_ABI_VERSION`. |
| `protoarc-rpc` *(planned)* | `default = []`, `std-server`, optional `mmap-sealed` | Core sans-I/O crate requires zero new `Cargo.lock` async dependencies. |

### 5.3 Orchestrator Wiring Rules

1. **Explicit Artifact Discovery (No Hardcoded Profile Paths Inside Bindings):**
   `bindings/zig/build.zig`, `bindings/cpp` compile commands, and `bindings/ts` build scripts accept explicit `PROTOARC_C_LIB_DIR` (defaulting to `../../target/debug` or `../../target/release`) and `PROTOARC_C_INCLUDE_DIR` (defaulting to `../../crates/protoarc-c/include`) overrides so any external orchestrator can inject staged build artifacts without patching binding files.
2. **ABI Version Handshake:**
   Every bridge (`bindings/zig`, `bindings/cpp`, `bindings/ts`) asserts `protoarc_abi_version() == PROTOARC_C_ABI_VERSION` at initialization / test startup so header-vs-library skew across orchestrator caches fails immediately with a clear diagnostic.
3. **Deterministic Codegen Inputs:**
   Code generation from `crates/protoarc-codec/fixtures/{mcp_v1,acp_v1}.proto` (or compiled `FileDescriptorSet` blobs) runs as an explicit pre-step before `zig build`, `clang++`, and `pnpm test`, producing deterministic sorted outputs (no timestamps or host-specific absolute paths in generated headers/modules).
