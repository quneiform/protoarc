---
kind: brief
work_item: rpc
effort: E1.0.1-rpc-framing-and-fragment-fanout
---

# rpc · E1.0.1-rpc-framing-and-fragment-fanout · Brief

Read [the technical architecture](../../../../architecture.md) (§4.1), [effort.md](effort.md), [assessment.md](assessment.md), and [followups.md](../../../../../work-items/rpc/followups.md). Task order and `write_scope` live in [plan.md](../../../../../work-items/rpc/proposed-protoarc-rpc/plan.md).

**Agent brief:** After `codec/yaml-toml-codecs` lands, create `crates/protoarc-rpc` (`#![forbid(unsafe_code)]`, sans-I/O core depending only on `protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-codec`, `bytes`, `thiserror`) and add it to workspace `Cargo.toml`. Implement `ProtoFramed`, `Grpc` (5-byte frame + trailers), `JsonRpc` (MCP `ToolResult` / ACP `SessionUpdate`), and `RestJson` (`ETag: "<alg>:<hex>"`, `If-None-Match` -> `304` short-circuit before node/cache touch, `Accept` content negotiation for JSON/YAML/TOML/ProtoWire), plus a feature-gated `std-server` (`std::net::TcpListener`) adapter. Resolve `rpc/E1.F1` and `rpc/E1.F2`.

**Handoff:** Consumed by `rpc/mmap-cache-demo` (Reader 1 Rust REST edge) and `polyglot-build`. Verify `cargo test -p protoarc-rpc --all-features --offline` and `cargo test --workspace --offline`.
