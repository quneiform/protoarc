# `protoarc-view`

**Composable, provenance-traced views and lenses over opaque `bytes` inside a `ProtoArc` tree — with exact `carrier` / `read` / `opened` accounting, minimal `PatchTree` (`PFD2`) edits, and `#![forbid(unsafe_code)]`.**

> **Normative spec:** [`docs/protoarc-view-spec.md`](../../docs/protoarc-view-spec.md) · **Disclosure & Algebra Laws (D1–D9):** [`docs/protoarc-07-algebra-spec.md`](../../docs/protoarc-07-algebra-spec.md) · **0.7 Developer Guide:** [`docs/protoarc-07-guide.md`](../../docs/protoarc-07-guide.md)

---

## Why `protoarc-view` Exists

A `ProtoArc` tree assigns every Protobuf field a structural `FieldPath`, stopping at opaque `bytes` leaves (HTTP requests, JSON-RPC bodies, Ethereum RLP transactions, Beacon SSZ containers, Celestia DA shares, paged guest memory, X.509 DER certificates, C structs).

Instead of inventing a second Merkle tree or rewriting raw wire bytes, **`protoarc-view`** continues *inside* those `bytes` leaves using ProtoArc's own `ByteRange` paths, `RegionMask` algebra, `PatchTree` (`PFD2`), and `FieldByteRangeProof`s:

- **One Merkle tree, one proof system:** Every decoded field records a [`ByteRegion`](src/region.rs) that converts directly to `RegionMask` (`to_region_mask`), `CommittedMaskTree` (`to_committed_mask_tree`), and `#![no_std]`-verifiable `FieldByteRangeProof`s (`prove_in`).
- **Composable nesting via `Derived`:** Bytes extracted by one view are themselves a `Bytes` source, pulling bit provenance backward through arbitrary stacks (e.g., `Pages` → `http::request` / `http::body` → `json::parse`, or `celestia::share_payload` → `celestia::decode_tx_raw`, or `http` → `base64::decode` → `der`).
- **Anti-malleability by default:** Security-sensitive decoders (`http`, `rlp`, `json`, `ssz`, `celestia`) refuse ambiguous or non-canonical encodings rather than silently normalizing them.

---

## Core Model

### 1. `Bytes` Sources

| Source | Wraps | Provenance Behavior |
|---|---|---|
| `InTree<'a>` | A single `bytes` leaf at `FieldPath` in a `ProtoArc` | Identity on bit offsets; `len()` / EOF checks record the end-sentinel bit `8 * len .. 8 * len + 1`. |
| `Pages<'a>` | A paged `map<uint64, bytes>` (`Radix16V1`) at stride `page_size` | Splits reads across page keys and includes each touched page's length sentinel `[8P - 1, 8P + 1)`. |
| `Derived<'a>` | Bytes projected out of an outer view (e.g., `http::body`, `base64::decode`, `rlp::list_item_bytes`) | Pulls `carrier` and `read` bit ranges backward through contiguous `Piece` mappings, unioning outer framing (`because`). |

### 2. Three-Region Provenance & Disclosure Honesty

Every decoder returns `Read<View>` with `outcome: Result<View, Refusal>` and total inspected `read: ByteRegion`. Each decoded field in `View::parts` carries a `Part { carrier, read }`, and cryptographic proofs add the third region:

$$\mathrm{carrier}(f) \;\subseteq\; \mathrm{read}(f) \;\subseteq\; \mathrm{opened}_{\text{chunk}}(f)$$

- **`carrier`:** The exact bits holding field $f$'s value (used by `put` / `put_patch` for minimal byte-range edits).
- **`read`:** Every bit that decided field $f$'s value — its `carrier` plus lengths, delimiters, keys, page-length sentinels, and outer framing (used by `View::touched(&written)` for sound incremental invalidation and minimal hydration).
- **`opened_chunk`:** The actual chunk-aligned plaintext bytes revealed by `FieldByteRangeProof::range_proof.opened` (e.g., 4 KiB chunks or `Pages` entries). Pass proofs to `ExposureTracker::audit_byte_range_proofs` so disclosure accounting always charges `opened_chunk`, never just `carrier`.

---

## Built-In Decoders

| Module | Format / Domain | Key Entry Points | Composes via `Derived` |
|---|---|---|---|
| [`http`](src/http.rs) | Strict HTTP/1.1 requests & chunked bodies | `request`, `body`, `header`, `METHOD`, `TARGET`, `VALUE` | Yes (`body`) |
| [`form`](src/form.rs) | `application/x-www-form-urlencoded` | `fields` | Yes |
| [`base64`](src/base64.rs) | Strict RFC 4648 Base64 | `decode` | Yes |
| [`rlp`](src/rlp.rs) | Canonical Ethereum RLP & EIP-1559 transactions | `decode`, `eip1559_tx`, `list_item_bytes` | Yes (`list_item_bytes`) |
| [`ssz`](src/ssz.rs) | Ethereum Beacon SSZ containers | `read_fixed_field`, `decode`, `variable_field_bytes`, `beacon_block_header_spec` | Yes (`variable_field_bytes`) |
| [`json`](src/json.rs) | Strict RFC 8259 JSON & JSON-RPC | `parse`, `object_path`, `object_string_path` | Yes (runs over `http::body`) |
| [`celestia`](src/celestia.rs) | Celestia 512 B DA shares & Cosmos `TxRaw` | `read_share_namespace`, `decode_share`, `share_payload`, `decode_tx_raw`, `tx_raw_field_bytes` | Yes (`share_payload`, `tx_raw_field_bytes`) |

Schema-driven internal views (`protoarc-der` for ASN.1 DER / X.509 and `protoarc-layout` for C structs / paged OS memory via `protoarc_layout::view`) also run directly over `protoarc_view::Bytes` (`InTree` and `Pages`).

---

## Quick Start

Enable via the workspace crate `protoarc-view` directly or via `protoarc = { version = "0.7", features = ["view"] }`.

### 1. Nested View + Byte-Range Proof + Disclosure Audit (HTTP → JSON-RPC)

```rust
use protoarc_tree::{ExposureTracker, FieldPath, ProtoArc, Sha256Alg};
use protoarc_view::{InTree, http, json};

// Given a ProtoArc holding an HTTP/1.1 JSON-RPC request in field #1 (or across `Pages`):
let src = InTree::new(&arc, &FieldPath::fields(&[1]))?.expect("bytes leaf");
let body = http::body(&src).outcome?;
let rpc = json::parse(&body).outcome?;

let method_path = json::object_string_path(&["method"]);
let part = &rpc.parts[&method_path];

// 1. Minimal byte-range proof covering only the bits that decided `method`:
let sha = Sha256Alg::new();
let proofs = part.read.prove_in(&arc, &sha)?;

// 2. Quantitative three-region disclosure audit (Carrier / Read / Opened chunks):
let mut tracker = ExposureTracker::new();
let audit = tracker.audit_byte_range_proofs(
    &part.carrier.to_region_mask(),
    &part.read.to_region_mask(),
    &proofs,
);
// `audit.opened_bytes` reports exact plaintext bytes revealed in the proof chunks,
// and `audit.discloses_region(&secret_region)` checks if any secret shares a chunk.
```

### 2. Minimal Derived-Field Edits via `put_patch` (`PFD2`)

```rust
use protoarc_tree::FieldPath;
use protoarc_view::{put_patch, ssz};

let spec = ssz::beacon_block_header_spec();
let (arc1, patch) = put_patch(
    &arc0,
    &FieldPath::fields(&[1]),
    |src| ssz::decode(src, &spec),
    &FieldPath::fields(&[ssz::beacon_header::STATE_ROOT]),
    &new_state_root,
)?;
// `patch` is a canonical `PatchTree` (PFD2) carrying ONLY the 32-byte overwrite
// (not the enclosing 112-byte blob), and `put_patch` verifies re-decoding changes
// nothing outside `STATE_ROOT`.
```

### 3. Sound Incremental Invalidation (`View::touched` & `DerivedCache`)

```rust
// Given a write region `written: ByteRegion` (e.g., from a PatchTree / FieldDiff):
let invalidated_fields = view.touched(&written);
// Any field NOT in `invalidated_fields` is guaranteed unchanged (Law 1: Non-Interference).
// Pair with `protoarc_tree::DerivedCache::plan_or_carry_forward` to skip recomputation
// whenever `written_mask.intersect(&part.read.to_region_mask()).is_empty()`.
```

---

## Format Geometry, Diffing & JSON Trade-Offs

How cheaply a view can isolate reads, proofs, and diffs depends directly on the underlying format's geometry:

- **Fixed-offset / length-indexed formats (`ssz`, C `layout`, `celestia` share headers, `Pages`):** Random access is $O(1)$. Editing one field never shifts sibling offsets, and a single-field read/proof only touches that field's exact bytes (plus its page/chunk).
- **Sequential delimited formats (`json`, `http`, `form`, `rlp` lists):** Because there is no offset table, a byte mutation at offset $p$ can change tokenization for every byte after $p$, so `Part::read` in `json::parse` necessarily includes the prefix scanned up to that key (plus a 1-byte lookahead delimiter on unquoted literals/numbers).
- **JSON diffing choices:**
  - Use **`protoarc-view::json`** when raw JSON wire bytes must remain verbatim (e.g., signed HTTP/JSON-RPC receipts, selective disclosure proofs, `ExposureTracker` audits, strict RFC 8259 anti-malleability).
  - Use **native `ProtoArc` trees** (`Radix16V1` maps) when you own the state representation and want $O(\Delta \log N)$ Merkle structural diffing and zero-copy forks without re-parsing JSON text.
  - For **high-throughput diffing of two raw JSON blobs** without building full `ProtoNode` trees, a SIMD structural bitmask + prefix/suffix narrowing + raw-span `memcmp` skip pass (planned future fast path) can emit `PatchTree` / `FieldDiff` directly while falling back to `protoarc-view::json` only when cryptographic provenance is required.

---

## The Six Universal Decoder Laws & Tests

Every decoder in `protoarc-view` is verified mechanistically against the six laws in [`docs/protoarc-view-spec.md`](../../docs/protoarc-view-spec.md):

1. **Non-Interference (Frame Law):** Writes disjoint from `read` / `shape` / `parts[p].read` cannot alter the outcome, field set, or field value.
2. **Sufficiency (Minimal Hydration):** Scrambling every byte outside `read` yields the exact same outcome.
3. **Composition (`Derived`):** Nesting decoders preserves carrier/read pullback and end-to-end non-interference.
4. **Canonical Strictness:** Ambiguous or non-canonical encodings are deterministically refused.
5. **Lens `put` / `put_patch` Laws:** Locality, PutGet, and GetPut hold; edits that affect any other field fail closed.
6. **Three-Region Disclosure Honesty:** $\mathrm{carrier}(f) \subseteq \mathrm{read}(f) \subseteq \mathrm{opened}_{\text{chunk}}(f)$ across all `FieldByteRangeProof`s.

### Running Tests & Benchmarks

```bash
# Run all protoarc-view law suites, decoder tests, and disclosure audits
cargo test -p protoarc-view

# Run the EVM/ABCI before-vs-after view & FunctorDemand benchmark
cargo run --release -p protoarc-view --example abci_evm_before_after_bench
```

Test suites in [`tests/`](tests/):
- [`tests/laws.rs`](tests/laws.rs) — Core source (`InTree`, `Pages`, `Derived`), HTTP, Base64, and lens `put` laws.
- [`tests/universal_decoder_laws.rs`](tests/universal_decoder_laws.rs) — All 6 universal laws across `http`, `form`, `base64`, `rlp`, `ssz`, `json`, and `celestia`.
- [`tests/abci_evm_decoders.rs`](tests/abci_evm_decoders.rs) — Strict RFC 8259 JSON, EIP-1559 RLP, Beacon SSZ, Celestia DA shares & `TxRaw` edge cases.
- [`tests/form.rs`](tests/form.rs) — URL-encoded form parsing and mutation laws.
- [`tests/put_patch_and_disclosure_audit.rs`](tests/put_patch_and_disclosure_audit.rs) — End-to-end `put_patch` (`PFD2`) and three-region HTTP bearer-token isolation audits.
