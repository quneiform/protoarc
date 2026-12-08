---
kind: effort
work_item: codec
status: draft
id: E1.0.1-yaml-toml-scanners-and-codecs
name: "YAML/TOML scanners & codecs, ColdView streaming, and FragmentCache LRU"
acceptance: [E1.A1, E1.A2, E1.A3]
invest:
  small: "Single landing scoped exclusively to crates/protoarc-codec/** (plus caller match updates for #[non_exhaustive] CodecId if any workspace crate matches exhaustively)."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-codec
competes_with: ""
retroactive: false
---

# codec · E1.0.1-yaml-toml-scanners-and-codecs · Effort

Small is in frontmatter; the consumer, acceptance criteria, and remaining INVEST fields are in [story.md](../../story.md). Track open questions in [followups.md](../../../../../work-items/codec/followups.md). See [brief.md](brief.md) and [assessment.md](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| `#[non_exhaustive]` `CodecId::{Json, ProtoWire, Yaml, Toml}`, hand-written `yaml_scanner` + `typed_yaml` + `dynamic_yaml`, `toml_scanner` + `typed_toml` + `dynamic_toml`, `ColdView` streaming encoder, and true LRU + singleflight `FragmentCache` | implementer | 1 focused landing (~3-5 days); assumes zero `serde` crates added to `Cargo.lock` and `#![forbid(unsafe_code)]` preserved |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `crates/protoarc-codec/fixtures/mcp_v1.proto`, `crates/protoarc-codec/fixtures/acp_v1.proto`, and dynamic/typed JSON/YAML/TOML test vectors | Run `cargo test -p protoarc-codec --offline` executing parity tests across `json_to_dynamic_protoarc`, `yaml_to_dynamic_protoarc`, and `toml_to_dynamic_protoarc`, typed `ToolResult` / `SessionUpdate` round-trips, and negative vectors (YAML `&anchor`/`*alias`, `!tag`, `---` multi-doc, YAML 1.1 `yes`/`no`, duplicate keys, TOML `nan`/`inf` in strict JSON-parity mode); also inspect `crates/protoarc-codec/Cargo.toml` and `src/lib.rs` | Identical `TreeHash` across JSON/YAML/TOML; byte-for-byte typed round-trip parity; negative inputs return `Err(CodecError::...)`; `#![forbid(unsafe_code)]` and zero `serde`/`serde_yaml`/`toml` dependencies confirmed |
| E1.A2 | `ColdView<'_, R>` over a `MemStore` / `ChunkReader` populated from `mcp.v1.ToolResult` and `acp.v1.SessionUpdate` with multi-chunk payloads | Run `cargo test -p protoarc-codec --offline -- cold_view` comparing streaming cold emission against `protoarc_to_{json,yaml,toml}` and `dynamic_protoarc_to_{json,yaml,toml}` | Output bytes match in-memory encoders identically for JSON, YAML, and TOML without constructing an intermediate full `ProtoArc` on the heap |
| E1.A3 | `FragmentCache` with capacity 2 and multi-threaded barrier threads encoding `(TreeHash, CodecId)` across `Json`, `ProtoWire`, `Yaml`, `Toml` | Run `cargo test -p protoarc-codec --offline -- fragment_cache` checking access-order LRU eviction (touching oldest key preserves it over never-re-read larger hash), concurrent miss coalescing (encode closure called once), and `a.as_ptr() == b.as_ptr()` | Encode callback runs exactly once per `(TreeHash, CodecId)` miss; LRU entry evicted instead of `BTreeMap::keys().next()`; returned `Bytes` share identical backing pointer |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| Pending (`proposed`) | Unrecorded | Pending `cargo test -p protoarc-codec --offline` |
