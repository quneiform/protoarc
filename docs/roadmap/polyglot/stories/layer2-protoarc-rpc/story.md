---
kind: story
work_item: rpc
id: layer2-protoarc-rpc
name: "Sans-I/O protoarc-rpc framing across ProtoFramed, gRPC, JSON-RPC, and REST"
consumer: application-author
acceptance: [E1.A1, E1.A2, E1.A3]
invest:
  independent: "Depends on yaml-toml-codecs (CodecId::{Json, Yaml, Toml, ProtoWire}, FragmentCache LRU + singleflight, ColdView streaming) and existing protoarc-wire (to_wire_with_scheme, root_from_wire, EncodingScheme); requires zero async runtime crates."
  negotiable: "Whether the optional async-http2 feature is deferred out of Cargo.lock completely or wired behind a separate opt-in feature flag while std-server (std::net) ships as default."
  valuable: "Application authors can serve one immutable ProtoArc tree + FragmentCache simultaneously across framed protobuf, gRPC, MCP/ACP JSON-RPC 2.0, and content-negotiated HTTP REST with O(1) ETag/304 short-circuiting."
  estimable: "One landing creating crates/protoarc-rpc/** and adding it to root Cargo.toml workspace members (~1,000-1,500 LOC), assuming sans-I/O Bytes framing + std::net::TcpListener std-server."
  testable: "Cargo tests verify multi-protocol framing over one ProtoArc + FragmentCache, Bytes::as_ptr() pointer sharing across concurrent responses, and If-None-Match -> 304 Not Modified without touching ProtoNode."
competes_with: ""
retroactive: false
---

# Polyglot · `protoarc-rpc` Multi-Protocol Sans-I/O Framing · Story

The consumer and the INVEST draft (except Small) are in frontmatter; Small is answered in each effort. See [the methodology README](../../../README.md) and [the polyglot roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | Given one immutable `ProtoArc` (`mcp.v1.ToolResult` or `acp.v1.SessionUpdate`) and shared `FragmentCache`, `protoarc-rpc` encodes and decodes `ProtoFramed`, `Grpc` (5-byte frame + status trailers), `JsonRpc` (JSON-RPC 2.0 MCP/ACP), and `RestJson` frames with zero async/runtime dependencies in its default sans-I/O core. |
| E1.A2 | Given an HTTP `RestJson` request with `If-None-Match: "<alg>:<hex>"` matching the root `TreeHash`, `RestJson` returns `304 Not Modified` without traversing `ProtoNode` or invoking `FragmentCache::get_or_encode`, and `Accept` negotiation (`application/json`, `application/yaml`, `application/toml`, `application/x-protobuf`) serves cached `Bytes` sharing backing pointers (`a.as_ptr() == b.as_ptr()`) across concurrent readers. |
| E1.A3 | With feature `std-server` enabled over `std::net::TcpListener`, live HTTP/1.1 REST, JSON-RPC 2.0, and length-prefixed `ProtoFramed` requests round-trip against `protoarc-rpc` with `--offline` Cargo builds requiring zero new external dependencies (`tokio`, `hyper`, `h2`, `tonic`). |

## Efforts

- [E1.0.1-rpc-framing-and-fragment-fanout](efforts/E1.0.1-rpc-framing-and-fragment-fanout/effort.md)
