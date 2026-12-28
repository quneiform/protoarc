# protoarc-wasm

Lightweight WebAssembly and zero-dependency wire verifier for canonical ProtoArc proofs and Cut transition witnesses defined in [proof.proto](../../proto/protoarc/proof.proto).

Depends strictly on protoarc-rule (SHA-256, BLAKE3, Keccak-256, and the canonical proof and witness wire decoder), with no Protobuf reflection runtime, no storage layer, and no filesystem or network dependencies.

## Building the WebAssembly Module

```bash
cargo build -p protoarc-wasm --target wasm32-unknown-unknown --profile wasm-release
```

The size-optimized, stripped module lands at `target/wasm32-unknown-unknown/wasm-release/protoarc_wasm.wasm` (430.7 KiB raw, 113.6 KiB gzipped in 0.9.2, including sparse Radix-16 map update and Cut transition verifiers).

## Status Codes and Root Inputs

Status-returning verification functions (all WebAssembly C-ABI exports and the `verify_*_wire` / `verify_cut_transition_status_wire` Rust helpers) return a signed status code:

- `0` (`STATUS_VALID`) — proof or Cut transition verified against the supplied root or Cut commitment
- `1` (`STATUS_INVALID`) — input decoded cleanly, but cryptographic or transition verification failed
- `-1` (`STATUS_MALFORMED`) — malformed input or non-canonical wire encoding
- `-2` (`STATUS_UNSUPPORTED`) — unsupported redaction mode, chunk configuration, or envelope variant

`compute_cut_commitment_wire` and `verify_cut_transition_wire` return `Result<Vec<u8>, RuleError>` (canonical wire bytes for `TreeHash` and `CutTransitionJournal`, respectively).

Root inputs accept either 33 raw bytes (`algorithm_id || digest[32]`) or canonical `protoarc.TreeHash` protobuf wire bytes. Default ProtoArc chunk parameters are `inline_bytes_threshold = 256`, `chunk_size = 4096`, `arity = 4`.

## Safe Rust Wire API

On native or wasm targets, callers in Rust can verify canonical wire bytes directly without managing linear-memory pointers:

- `decode_root_input` and `compute_cut_commitment_wire`
- `verify_field_proof_wire`, `verify_byte_range_proof_wire`, `verify_field_byte_range_proof_wire`
- `verify_collection_proof_wire`, `verify_keyed_map_inclusion_wire`, `verify_keyed_map_absence_wire`, `verify_map_field_absence_wire`
- `verify_cut_indexed_inclusion_wire`, `verify_cut_indexed_absence_wire`, `verify_cut_windowed_washout_wire`
- `verify_cut_transition_wire` (returns canonical `CutTransitionJournal` wire bytes) and `verify_cut_transition_status_wire` (returns a signed status code)
- `verify_envelope_wire` (verifies single-root `ProofEnvelope` variants; `ProofEnvelope::CutWindowedWashout` and `ProofEnvelope::CutTransition` return `STATUS_UNSUPPORTED` here — call `verify_cut_windowed_washout_wire` or `verify_cut_transition_wire` / `verify_cut_transition_status_wire` instead)

## Exported WebAssembly C ABI

On `wasm32` targets, protoarc-wasm exports 13 C-ABI functions:

| Export | Role |
|---|---|
| `protoarc_abi_version` | Returns the linear-memory ABI version (currently 1). |
| `protoarc_alloc` | Allocates a buffer in WebAssembly linear memory. |
| `protoarc_dealloc` | Frees a buffer previously allocated by `protoarc_alloc`. |
| `protoarc_verify_field_proof` | Verifies a canonical `FieldProof` against a root, chunk config, and redaction mode. |
| `protoarc_verify_byte_range_proof` | Verifies a standalone `ByteRangeProof` against a chunk-tree root. |
| `protoarc_verify_field_byte_range_proof` | Verifies a composed `FieldByteRangeProof` against a tree root and redaction mode. |
| `protoarc_verify_collection_proof` | Verifies a 4-ary `CollectionProof` against a collection root. |
| `protoarc_verify_keyed_map_inclusion` | Verifies a Radix-16 `KeyedMapInclusionProof` against a map root. |
| `protoarc_verify_keyed_map_absence` | Verifies a Radix-16 `KeyedMapAbsenceProof` against a map root. |
| `protoarc_verify_map_field_absence` | Verifies a `MapFieldAbsenceProof` against an enclosing tree root. |
| `protoarc_verify_cut_windowed_washout` | Verifies a `CutWindowedWashoutProof` against a `CutCommitment`, index name, concept key, and ordinal window. |
| `protoarc_verify_cut_transition` | Verifies a canonical `CutTransitionWitness` (sparse S0 to S1 state and derived-index transition plus read/absence preconditions). |
| `protoarc_verify_envelope` | Verifies any single-root proof wrapped in a versioned `ProofEnvelope`. |

### JavaScript Example

```js
const { instance } = await WebAssembly.instantiateStreaming(
  fetch("/protoarc_wasm.wasm"),
);
const {
  memory,
  protoarc_alloc,
  protoarc_dealloc,
  protoarc_verify_field_proof,
} = instance.exports;

function writeBytes(bytes) {
  const ptr = protoarc_alloc(bytes.length);
  new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
  return ptr;
}

const rootPtr = writeBytes(rootBytes);
const proofPtr = writeBytes(proofBytes);
const status = protoarc_verify_field_proof(
  rootPtr,
  rootBytes.length,
  proofPtr,
  proofBytes.length,
  256n,  // inline_bytes_threshold (ProtoArc workspace default)
  4096n, // chunk_size
  4,     // arity
  0,     // RedactionMode::None (1 = PlainHash)
);
protoarc_dealloc(rootPtr, rootBytes.length);
protoarc_dealloc(proofPtr, proofBytes.length);
```
