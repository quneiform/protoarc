# protoarc-view

Composable, provenance-traced views and lenses over opaque byte fields inside a ProtoArc tree — with exact carrier/read/opened disclosure accounting, minimal PatchTree (PFD2) edits, cold chunk-level reads and patching, and zero unsafe code.

- [protoarc-view Specification](../../docs/protoarc-view-spec.md)
- [Mask & Disclosure Algebra Spec (Laws D1–D9)](../../docs/protoarc-07-algebra-spec.md)
- [ProtoArc 0.9 Developer Guide](../../docs/protoarc-09-guide.md)

---

## Why protoarc-view Exists

A ProtoArc tree gives every protobuf field a structural path, stopping at opaque byte leaves such as HTTP requests, JSON-RPC payloads, Ethereum RLP transactions, Beacon SSZ containers, Celestia DA shares, paged guest memory, X.509 DER certificates, or C structures.

Rather than inventing a second Merkle tree or rewriting raw wire bytes, protoarc-view continues inside those byte leaves using ProtoArc's own byte-range paths, region masks, PatchTree deltas, and byte-range proofs:

- **One Merkle tree, one proof system.** Every decoded field records a byte region that converts directly to a RegionMask, a committed mask tree, and no-std verifiable byte-range proofs.
- **Composable nesting.** Bytes extracted by one view are themselves a `Bytes` source via `Derived`, pulling bit provenance backward through arbitrary stacks — for example, paged memory to HTTP body to JSON, Celestia share payload to Cosmos TxRaw, or HTTP to Base64 to DER.
- **Anti-malleability by default.** Security-sensitive decoders (HTTP, RLP, JSON, SSZ, and Celestia) refuse ambiguous or non-canonical encodings instead of silently normalizing them.

---

## Core Model

### Byte sources

| Source | Wraps | Provenance behavior |
|---|---|---|
| InTree | A single in-memory bytes leaf at a field path | Identity on bit offsets; length and EOF checks record the end-sentinel bit. |
| ColdInTree | A cold or partially hydrated bytes leaf backed by a BlockStore | Reads only the overlapping 4 KiB chunks needed for the view while preserving identical bit provenance. |
| Pages | A paged Radix-16 map of fixed-size byte pages | Splits reads across page keys and records each touched page's length sentinel. |
| Derived | Bytes projected out of an outer view (such as an HTTP body or Base64 output) | Pulls carrier and read bit ranges backward through contiguous piece mappings, unioning outer framing. |

### Three-region disclosure honesty

Every decoder returns an outcome paired with the total inspected read region, and each decoded field carries its own carrier and read regions. Cryptographic proofs add the third region:

$$\mathrm{carrier}(f) \subseteq \mathrm{read}(f) \subseteq \mathrm{opened}_{\text{chunk}}(f)$$

- **Carrier** is the exact set of bits holding field f's value, used by `put` and `put_patch` for minimal byte-range overwrites.
- **Read** is every bit that decided field f's value — its carrier plus lengths, delimiters, keys, page sentinels, and outer framing — used by `View::touched` for sound incremental invalidation and minimal hydration.
- **Opened chunk** is the chunk-aligned plaintext actually revealed by a byte-range proof (such as 4 KiB chunks or page entries). Pass proofs to `ExposureTracker::audit_byte_range_proofs` so disclosure accounting always charges the full opened chunks, not just the carrier.

---

## Built-In Decoders

| Module | Format / domain | Key entry points | Composes via Derived |
|---|---|---|---|
| [http](src/http.rs) | Strict HTTP/1.1 requests and chunked bodies | `request`, `body`, `header` | Yes (`body`) |
| [form](src/form.rs) | URL-encoded form bodies | `pairs`, `decode` | Yes |
| [base64](src/base64.rs) | Strict RFC 4648 Base64 | `decode` | Yes |
| [rlp](src/rlp.rs) | Canonical Ethereum RLP and EIP-1559 transactions | `decode`, `eip1559_tx`, `list_item_bytes` | Yes (`list_item_bytes`) |
| [ssz](src/ssz.rs) | Ethereum Beacon SSZ containers | `read_fixed_field`, `decode`, `variable_field_bytes` | Yes (`variable_field_bytes`) |
| [json](src/json.rs) | Strict RFC 8259 JSON and JSON-RPC | `parse`, `object_path`, `object_string_path` | Yes (runs over HTTP body) |
| [celestia](src/celestia.rs) | Celestia 512 B DA shares and Cosmos TxRaw | `read_share_namespace`, `decode_share`, `share_payload`, `decode_tx_raw` | Yes (`share_payload`, `tx_raw_field_bytes`) |

The companion schema-driven crates protoarc-der (ASN.1 DER and X.509) and protoarc-layout (C structures and paged memory) run directly over protoarc-view sources as well.

---

## Quick Start

Enable via protoarc-view directly or via the root crate feature:

```toml
[dependencies]
protoarc = { version = "0.9", features = ["view"] }
```

### 1. Nested view, byte-range proof, and disclosure audit (HTTP to JSON-RPC)

```rust
use protoarc::view::{InTree, http, json};
use protoarc::{ExposureTracker, FieldPath, RegionMask, Sha256Alg};

// Decode an HTTP/1.1 JSON-RPC request stored in field 1 (or across Pages):
let src = InTree::new(&arc, &FieldPath::fields(&[1]))?.expect("bytes leaf");
let body = http::body(&src)?;
let rpc = json::parse(&body).outcome?;

let method_path = json::object_string_path(&["method"]);
let part = &rpc.parts[&method_path];

// 1. Generate minimal byte-range proofs covering only the bits that decided method:
let sha = Sha256Alg::new();
let proofs = part.read.prove_in(&arc, &sha)?;

// 2. Audit exact carrier, read, and opened-chunk exposure:
let tracker = ExposureTracker::new();
let audit = tracker.audit_byte_range_proofs(
    "verifier",
    &part.carrier.to_region_mask(),
    &part.read.to_region_mask(),
    &proofs,
    &sensitive_region,
    None,
);
```

### 2. Minimal derived-field edits (hot or cold)

Use `put_patch` for in-memory trees or `put_patch_hydrating` when mutating a cold chunked blob backed by a BlockStore:

```rust
use protoarc::FieldPath;
use protoarc::view::{put_patch, ssz};

let spec = ssz::beacon_block_header_spec();
let (arc1, patch) = put_patch(
    &arc0,
    &FieldPath::fields(&[1]),
    |src| ssz::decode(src, &spec),
    &FieldPath::fields(&[ssz::beacon_header::STATE_ROOT]),
    &new_state_root,
)?;
// patch carries only the 32-byte overwrite, and put_patch verifies re-decoding
// changes nothing outside STATE_ROOT.
```

### 3. Sound incremental invalidation

```rust
// Given a write region produced by a PatchTree or FieldDiff:
let invalidated_fields = view.touched(&written);
// Any field outside invalidated_fields is guaranteed unchanged (Non-Interference).
```

---

## Format Geometry and Diffing Trade-Offs

How cheaply a view can isolate reads, proofs, and diffs depends directly on the format's geometry:

- **Fixed-offset and length-indexed formats (SSZ, C layouts, Celestia share headers, paged memory):** Random access is O(1). Editing one field never shifts sibling offsets, and a single-field read or proof touches only that field's bytes plus its enclosing page or chunk.
- **Sequential delimited formats (JSON, HTTP, form, RLP lists):** Without an offset table, an edit at offset p can alter tokenization after p, so a field's read region necessarily includes the prefix scanned up to that key plus any lookahead delimiter.
- **Choosing between raw JSON views and native ProtoArc trees:** Use protoarc-view's JSON decoder when raw wire JSON must stay verbatim (signed receipts, selective disclosure, RFC 8259 anti-malleability). Use native ProtoArc trees with Radix-16 maps when you own the state representation and want O(delta log N) structural diffing and copy-on-write forks without re-parsing text.

---

## Universal Decoder Laws and Tests

Every decoder in protoarc-view is tested mechanistically against the six universal laws in [docs/protoarc-view-spec.md](../../docs/protoarc-view-spec.md):

1. **Non-interference (Frame Law):** Writes disjoint from a view's read region cannot alter the outcome, field set, or field value.
2. **Sufficiency:** Scrambling every byte outside the read region yields the exact same outcome.
3. **Composition:** Nesting decoders preserves carrier and read pullback and end-to-end non-interference.
4. **Canonical strictness:** Ambiguous or non-canonical encodings are deterministically refused.
5. **Lens put laws:** Locality, PutGet, and GetPut hold; edits that affect any other field fail closed.
6. **Three-region disclosure honesty:** Carrier is contained in read, which is contained in the opened proof chunks.

```bash
# Run all protoarc-view law suites, decoder tests, and cold-patch tests
cargo test -p protoarc-view

# Run the EVM/ABCI view and FunctorDemand benchmark
cargo run --release -p protoarc-view --example abci_evm_before_after_bench
```

Test suites live in [tests/](tests/): [laws.rs](tests/laws.rs), [universal_decoder_laws.rs](tests/universal_decoder_laws.rs), [abci_evm_decoders.rs](tests/abci_evm_decoders.rs), [form.rs](tests/form.rs), [put_patch_and_disclosure_audit.rs](tests/put_patch_and_disclosure_audit.rs), and [cold_patch_08.rs](tests/cold_patch_08.rs).
