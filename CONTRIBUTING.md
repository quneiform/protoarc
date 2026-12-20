# Contributing to `protoarc`

Thank you for your interest in contributing to `protoarc`.

## Before You Start

- **Open an issue first** for substantial features, wire/commitment format changes, or architectural proposals so we can align on design before implementation.
- Small bug fixes, test additions, and documentation improvements can be opened directly as pull requests.
- For private coordination or questions, reach out via GitHub Discussions/Issues or email the maintainers (`brian@quneiform.com`).

## Running Checks & Tests

Before opening a pull request, please run the full workspace verification suite:

```bash
# Formatting
cargo fmt --all -- --check

# Clippy (warnings denied)
cargo clippy --workspace --all-targets -- -D warnings

# Workspace unit & conformance tests
cargo test --workspace

# Optional: Lean 4 formal disclosure proofs (requires Lean 4.37+)
lean proofs/ProtoArcDisclosure.lean
```

## Coding & Architecture Guidelines

- Keep core crates (`protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-codegen`) free of unnecessary external runtime dependencies (`no_std`-friendly with `buffa`).
- Enforce `#![forbid(unsafe_code)]` across pure-Rust core crates (confining `unsafe` strictly to optional `mmap` slabs).
- State explicit bounds for decoders, caches, buffers, and recursion depths; fail visibly with typed errors rather than substituting defaults.
- Changes to canonical hashing (`PARC3`), field deltas (`PFD1`), or proof formats (`PFV1`) must include differential conformance tests and preserve canonical test vectors.

## Licensing

`protoarc` is dual-licensed under the **MIT License** ([LICENSE-MIT](LICENSE-MIT)) and the **Apache License, Version 2.0** ([LICENSE](LICENSE)).

Unless you explicitly state otherwise, any submission intentionally provided for inclusion in `protoarc` by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
