---
kind: story
work_item: codec
id: layer1-yaml-toml-codecs
name: "YAML 1.2 & TOML v1.0 streaming codecs, ColdView streaming, and FragmentCache LRU"
consumer: application-author
acceptance: [E1.A1, E1.A2, E1.A3]
invest:
  independent: "Depends only on existing protoarc-codec (JsonScanner, FragmentCache, SharedUtf8, fixtures/mcp_v1.proto, fixtures/acp_v1.proto) and protoarc-tree (ProtoArc, ColdView, ChunkReader); no pending upstream schema or ABI changes."
  negotiable: "Whether TOML local-only date/time values without an offset fail in strict JSON-parity dynamic mode or emit ISO strings by default, and the exact ColdView streaming buffer size."
  valuable: "Application authors can ingest and emit YAML 1.2 and TOML v1.0 alongside JSON with identical canonical TreeHash digests, stream cold mmap trees without full-tree heap hydration, and share encoded Bytes across concurrent readers with true LRU eviction."
  estimable: "One cohesive landing inside crates/protoarc-codec/ (~1,200-1,800 LOC across yaml_scanner, toml_scanner, typed_*, dynamic_*, cold streaming, FragmentCache LRU + singleflight, and tests), assuming zero serde dependencies."
  testable: "Cargo unit and integration tests verify TreeHash parity across JSON/YAML/TOML, invalid-input rejection, mcp_v1.proto/acp_v1.proto typed round-trips, ColdView streaming equivalence, FragmentCache LRU/pointer sharing, #![forbid(unsafe_code)], and zero serde dependencies."
competes_with: ""
retroactive: false
---

# Polyglot · YAML 1.2 & TOML v1.0 Streaming Codecs · Story

The consumer and the INVEST draft (except Small) are in frontmatter; Small is answered in each effort. See [the methodology README](../../../README.md) and [the polyglot roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | Given semantically equivalent documents in JSON, YAML 1.2, and TOML v1.0, `json_to_dynamic_protoarc`, `yaml_to_dynamic_protoarc`, and `toml_to_dynamic_protoarc` produce identical `TreeHash` digests, typed `mcp.v1.ToolResult` and `acp.v1.SessionUpdate` values round-trip byte-for-byte, and invalid constructs (YAML anchors/aliases, YAML 1.1 `yes`/`no`, duplicate keys, `NaN`/`Inf` in strict mode) fail with typed `CodecError`s. |
| E1.A2 | Given a `ColdView` backed by a chunked `ChunkReader`, the streaming cold-tree encoder emits JSON, YAML, and TOML outputs identical to in-memory `protoarc_to_*` without hydrating a full `ProtoArc` tree onto the heap. |
| E1.A3 | Given concurrent readers requesting the same `(TreeHash, CodecId)` across `CodecId::{Json, ProtoWire, Yaml, Toml}`, `FragmentCache` coalesces concurrent misses, evicts least-recently-used entries rather than smallest `TreeHash`, and returns cloned `Bytes` sharing the exact backing pointer (`a.as_ptr() == b.as_ptr()`). |

## Efforts

- [E1.0.1-yaml-toml-scanners-and-codecs](efforts/E1.0.1-yaml-toml-scanners-and-codecs/effort.md)
