# protoarc-rule

Zero-std, `#![forbid(unsafe_code)]` verification and canonical hashing core for ProtoArc commitment format v3 (PARC3 v1/v2).

## What It Provides

- **Canonical tree hashing and stored block codecs:** Compact unified node bodies (`PA3M`, `PA3B`, `PA3C`, `PA3N`, `PA3S`, `PA3L`, `PA3I`, `PA3R`, `PA3X` under `RedactionMode::None`, plus `PH3M`/`PH3B`/`PH3C`/`PH3N`/`PH3S`/`PH3H` under `RedactionMode::PlainHash`) defaulting to single-hash SHA-256 with opt-in BLAKE3 and Keccak-256 support.
- **No-std proof and update-witness verifiers (with `alloc`):** Verifies `FieldProof`, `ByteRangeProof`, `FieldByteRangeProof`, `FieldByteRangeUpdateWitness` (with chunk-boundary UTF-8 validation), `CollectionProof`, Radix-16 keyed-map inclusion/absence proofs and sparse `KeyedMapUpdateWitness` (`WitnessFieldEdit::MapCollection`, `verify_and_update_radix16_v1*`, `verify_and_update_batch_tree`), `MapFieldAbsenceProof`, `UpdateWitness`, `CutCommitment` (`protoarc.cut.v1`) derived-index proofs, and zero-serde `CutTransitionWitness` / `CutTransitionJournal` transitions (`verify_cut_transition*`, `verify_cut_transition_wire_with*`) with zero per-step map or slice cloning on proof walks.
- **Canonical proof and witness wire codec (`proof_codec`):** Zero-dependency encoder and decoder matching [proto/protoarc/proof.proto](../../proto/protoarc/proof.proto) byte-for-byte (`to_wire_bytes` / `from_wire_bytes` including `ProofEnvelope::CutTransition`). zkVM guests can verify canonical wire witnesses directly with zero `serde` or `postcard` (see [examples/zk-transition](../../examples/zk-transition/README.md)); optional `serde` derives remain available behind the `serde` feature.

## Features

- `alloc` (default): enables heap-backed decoders, proof and transition witness structs, verifiers, and `proof_codec` with single-hash SHA-256 only.
- `blake3`: enables built-in BLAKE3 hashing and commitment profile helpers.
- `keccak256`: enables built-in Keccak-256 hashing and commitment profile helpers.
- `multihash`: convenience bundle enabling both `blake3` and `keccak256`.
- `serde`: derives `Serialize` and `Deserialize` on proof and witness types in `#![no_std]` + `alloc`.

See the [normative wire and hash grammar](SPEC.md), [examples/zk-transition](../../examples/zk-transition/README.md), and the [ProtoArc README](../../README.md) for full details.
