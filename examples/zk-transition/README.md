# Minimal Zero-Serde zkVM Cut Transition Verifier

This example shows how to prove an authenticated ProtoArc Cut transition from state S0 to S1 alongside a Cut-bound derived secondary index from I0 to I1 inside a no-std zkVM guest with zero serde, zero postcard, and zero schema code generation in the guest.

## Architecture

1. **Host (protoarc):** Advances state S0 to S1 (including sparse Radix16V1 maps) and derived index I0 to I1 via `CommittedDerivedIndex::build_transition_witness` (or builds a standalone state-only witness via `ProtoArc::build_transition_witness`), attaches any required pre-transition or post-transition read or absence proofs, and encodes the resulting `CutTransitionWitness` (or `ProofEnvelope::CutTransition`) to canonical protobuf wire bytes with `.to_wire_bytes()`.
2. **Guest (protoarc-rule only, no-std + alloc):** Decodes the canonical witness wire bytes, verifies the sparse state and derived-index transitions plus all attached read/absence proofs through `verify_cut_transition_wire_with_rule`, checks the application transition invariant, and emits canonical `CutTransitionJournal` wire bytes (`prev_cut_digest`, `next_cut_digest`, `prev_cut_sequence`, `next_cut_sequence`, `schema_digest`). For browser and edge verification, protoarc-wasm exposes the same wire verifier as `verify_cut_transition_wire`, `verify_cut_transition_status_wire`, and the C-ABI export `protoarc_verify_cut_transition`.

The entire guest module in [src/lib.rs](src/lib.rs) depends only on protoarc-rule with `default-features = false, features = ["alloc"]`.

## Running the Demo and Tests

```bash
cargo check -p protoarc-zk-transition-example --lib
cargo run -p protoarc-zk-transition-example --example zk_transition_demo
cargo test -p protoarc-zk-transition-example
```

## Plugging into a zkVM Guest (~25 Lines)

Any zkVM that provides a SHA-256 precompile implements the `RuleHasher` trait once and calls the exact same guest function.

### Jolt Whiteout (SHA-256 inline precompile)

```rust
#![no_std]
extern crate alloc;

use jolt_inlines_sha2::Sha256;
use protoarc_rule::{AlgorithmId, ChunkTreeConfig, RuleHasher};
use protoarc_zk_transition_example::verify_ledger_append_transition;

#[derive(Clone)]
struct JoltSha256(Sha256);

impl RuleHasher for JoltSha256 {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = AlgorithmId::SHA256;
    fn new() -> Self { Self(Sha256::new()) }
    fn update(&mut self, bytes: &[u8]) { self.0.update(bytes); }
    fn finalize(self) -> [u8; 32] { self.0.finalize() }
}

#[jolt::provable(stack_size = 65536, max_input_size = 16384, max_output_size = 256)]
fn prove_cut_transition(witness_bytes: &[u8], category: &str) -> alloc::vec::Vec<u8> {
    let cfg = ChunkTreeConfig::new(256, 4096, 4).unwrap();
    verify_ledger_append_transition::<JoltSha256>(witness_bytes, category, &cfg)
        .expect("invalid Cut transition")
}
```

### RISC Zero (SHA-256 precompile)

```rust
#![no_std]
extern crate alloc;

use alloc::vec::Vec;
use protoarc_rule::{AlgorithmId, ChunkTreeConfig, RuleHasher};
use protoarc_zk_transition_example::verify_ledger_append_transition;
use risc0_zkvm::guest::env;
use risc0_zkvm::sha::{Impl as Risc0Sha, Sha256 as _};

#[derive(Clone)]
struct Risc0Sha256(Vec<u8>);

impl RuleHasher for Risc0Sha256 {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = AlgorithmId::SHA256;
    fn new() -> Self { Self(Vec::new()) }
    fn update(&mut self, bytes: &[u8]) { self.0.extend_from_slice(bytes); }
    fn finalize(self) -> [u8; 32] { *Risc0Sha::hash_bytes(&self.0).as_bytes() }
}

fn main() {
    let mut len_buf = [0u8; 4];
    env::read_slice(&mut len_buf);
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut witness_bytes = alloc::vec![0u8; len];
    env::read_slice(&mut witness_bytes);
    let cfg = ChunkTreeConfig::new(256, 4096, 4).unwrap();
    let journal = verify_ledger_append_transition::<Risc0Sha256>(&witness_bytes, "dept:03", &cfg)
        .expect("invalid Cut transition");
    env::commit_slice(&journal);
}
```

### Open Magnetar (SHA-256 precompile)

Wire Magnetar's inline SHA-256 implementation into the identical `RuleHasher` trait shown above and invoke `verify_ledger_append_transition::<MagnetarSha256>(&witness_bytes, category, &cfg)` — returning or committing the emitted canonical `CutTransitionJournal` wire bytes directly without serde or postcard.
