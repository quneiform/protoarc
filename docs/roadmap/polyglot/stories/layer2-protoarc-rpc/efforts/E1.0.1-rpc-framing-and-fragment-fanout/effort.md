---
kind: effort
work_item: rpc
status: draft
id: E1.0.1-rpc-framing-and-fragment-fanout
name: "Create crates/protoarc-rpc sans-I/O framing + optional std-server adapter"
acceptance: [E1.A1, E1.A2, E1.A3]
invest:
  small: "Single landing adding crates/protoarc-rpc/** and registering it in workspace Cargo.toml, with #![forbid(unsafe_code)] and zero new Cargo.lock external crates."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-codec
  - crates/protoarc-wire
competes_with: ""
retroactive: false
---

# rpc · E1.0.1-rpc-framing-and-fragment-fanout · Effort

Small is in frontmatter; the consumer, acceptance criteria, and remaining INVEST fields are in [story.md](../../story.md). Track `rpc-async-transport` (`E1.F1`) and `E1.F2` in [followups.md](../../../../../work-items/rpc/followups.md). See [brief.md](brief.md) and [assessment.md](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| New workspace crate `crates/protoarc-rpc` (`ProtoFramed`, `Grpc`, `JsonRpc`, `RestJson`, plus `std-server` adapter) | implementer | 1 landing (~3-4 days) after `yaml-toml-codecs`; assumes zero `tokio`/`hyper`/`h2`/`tonic` added to `Cargo.lock` |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `mcp.v1.ToolResult` and `acp.v1.SessionUpdate` `ProtoArc` trees + one shared `FragmentCache`; `crates/protoarc-rpc/Cargo.toml` inspected | Run `cargo test -p protoarc-rpc --offline` encoding/decoding frames across `ProtoFramed` (`to_wire_with_scheme`/`root_from_wire`), `Grpc` (5-byte header `0x00 + u32 BE len` + `ProtoWire` + `grpc-status` trailer), `JsonRpc` (2.0 request/response/error), and `RestJson`; inspect `Cargo.toml` for `#![forbid(unsafe_code)]` and zero async deps | All 4 bridges decode back to matching `TreeHash`; `Grpc` and `ProtoFramed` share `CodecId::ProtoWire` `Bytes`; `JsonRpc` and `RestJson` share `CodecId::Json` `Bytes` |
| E1.A2 | Instrumented `FragmentCache` encode counter + `RestJson` handler with `ETag: "<alg>:<hex>"` and `If-None-Match` | Run `cargo test -p protoarc-rpc --offline -- etag_and_fanout` with (1) matching `If-None-Match`, (2) `Accept: application/yaml` / `application/toml` / `application/json`, and (3) multi-thread concurrent requests | Matching `If-None-Match` yields `304 Not Modified` with encode counter == 0; concurrent `Accept` requests share `Bytes::as_ptr()` per `(TreeHash, CodecId)` |
| E1.A3 | `std-server` feature enabled on `crates/protoarc-rpc` binding an ephemeral `127.0.0.1:0` `std::net::TcpListener` | Run `cargo test -p protoarc-rpc --features std-server --offline -- std_server` issuing live TCP HTTP/1.1 REST (`200` + `ETag`, `304`), JSON-RPC 2.0, and `ProtoFramed` requests | All live socket round-trips pass with `--offline` Cargo build and zero new `Cargo.lock` dependencies |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| Pending (`proposed`, depends on `yaml-toml-codecs`) | Unrecorded | Pending `cargo test -p protoarc-rpc --offline` |
