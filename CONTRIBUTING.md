# Contributing to ProtoArc

Thank you for your interest in contributing to ProtoArc.

## Before You Start

- **Open an issue first** for substantial features, wire or commitment format changes, or architectural proposals so we can align on design before implementation.
- Small bug fixes, test additions, and documentation improvements can be opened directly as pull requests.
- For private coordination or questions, reach out via GitHub Discussions/Issues or email the maintainers (`brian@quneiform.com`).

## Running Checks and Tests

Before opening a pull request, please run the workspace verification suite (MSRV 1.90):

```bash
# Formatting
cargo fmt --all -- --check

# Clippy across all targets and features (warnings denied)
cargo clippy --workspace --all-targets --all-features -- -D warnings

# Workspace unit, doc, and conformance tests
cargo test --workspace --all-features

# No-std core rule crate checks
cargo check -p protoarc-rule --no-default-features
cargo check -p protoarc-rule --no-default-features --features alloc

# WebAssembly verifier target check
cargo clippy -p protoarc-wasm --target wasm32-unknown-unknown -- -D warnings

# Optional: Lean 4 formal disclosure proofs (requires Lean 4.37+)
lean proofs/ProtoArcDisclosure.lean

# Optional: TLC verification of all 6 TLA+ safety models and 18 bug-injection controls
python3 proofs/tla/check_all.py /path/to/tla2tools.jar
```

## Coding and Architecture Guidelines

- Keep workspace manifests repository-contained (`cargo test --test layering_invariants`) and keep core crates (protoarc-rule, protoarc-tree, protoarc-wire, protoarc-codegen) free of unnecessary external runtime dependencies.
- Enforce `#![forbid(unsafe_code)]` across pure-Rust library crates, confining unsafe code strictly to optional mmap slabs and the `wasm32` C-ABI boundary in protoarc-wasm.
- State explicit bounds for decoders, caches, buffers, and recursion depths; fail closed with typed errors rather than substituting defaults.
- Keep `stdarc/` and `crates/protoarc-stdarc/proto/stdarc/` byte-identical (verified by `bundled_stdarc_protos_match_workspace_root`).
- Changes to canonical hashing (PARC3), field or patch deltas (PFD1/PFD2), representation blocks (PARM), or the proof wire format (`proto/protoarc/proof.proto`) must include differential conformance tests and preserve canonical test vectors.

## Licensing

ProtoArc is dual-licensed under the MIT License ([LICENSE-MIT](LICENSE-MIT)) and the Apache License, Version 2.0 ([LICENSE](LICENSE)).

Unless you explicitly state otherwise, any submission intentionally provided for inclusion in ProtoArc by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
