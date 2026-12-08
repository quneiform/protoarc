---
kind: assessment
work_item: rpc
effort: E1.0.1-rpc-framing-and-fragment-fanout
---

# rpc · E1.0.1-rpc-framing-and-fragment-fanout · Assessment

Assessed from [effort.md](effort.md) before scheduling in [plan.md](../../../../../work-items/rpc/proposed-protoarc-rpc/plan.md).

| Question | Assessment |
|---|---|
| Architectural fit | Completes Layer 3 of `docs/CODECS.md` (Tier 2 in this roadmap) directly atop `protoarc-codec`'s `FragmentCache` (`(TreeHash, CodecId) -> Bytes`) and `protoarc-wire`'s `to_wire_with_scheme` / `root_from_wire`. |
| Major friction or mismatch | `Cargo.lock` currently has **zero** async/HTTP2 crates (`tokio`, `hyper`, `h2`, `tonic` are all absent). Pulling them in would break offline-first `--offline` vendoring and bloat the core build graph. |
| Impact and options | Keeping `protoarc-rpc` sans-I/O with an optional `std-server` (`std::net::TcpListener`) adapter satisfies Rust REST, JSON-RPC, and framed protobuf without touching `Cargo.lock`, while leaving `async-http2` explicitly deferred in `rpc/E1.F1`. |
| Decision and validation | Build `protoarc-rpc` as a pure sans-I/O framing crate + feature-gated `std-server` adapter; verify `ETag`/`304`, `Accept` negotiation, and `Bytes::as_ptr()` sharing with `cargo test -p protoarc-rpc --features std-server --offline`. |
| Planning consequence | Sequence after `yaml-toml-codecs`; runs in parallel with `c-slab-abi` and `polyglot-codegen`. Settles `rpc/E1.F1` and `rpc/E1.F2`. |
