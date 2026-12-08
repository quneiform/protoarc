---
kind: brief
work_item: codec
effort: E1.0.1-yaml-toml-scanners-and-codecs
---

# codec · E1.0.1-yaml-toml-scanners-and-codecs · Brief

Read [the technical architecture](../../../../architecture.md), [effort.md](effort.md), [assessment.md](assessment.md), and [followups.md](../../../../../work-items/codec/followups.md). Task order and `write_scope` live in [plan.md](../../../../../work-items/codec/proposed-yaml-toml-codecs/plan.md).

**Agent brief:** Starting from `feat/protoarc-codec` (`crates/protoarc-codec/src/{lib.rs,json_scanner.rs,typed_json.rs,dynamic_json.rs}`), implement `#[non_exhaustive]` `CodecId::{Json, ProtoWire, Yaml, Toml}`, zero-`serde` streaming YAML 1.2 (`yaml_scanner`, `typed_yaml`, `dynamic_yaml`) and TOML v1.0 (`toml_scanner`, `typed_toml`, `dynamic_toml`) codecs borrowing plain unescaped scalars as `Cow<'a, str>`, a `ColdView`/`StoreBackedTree` streaming encoder path, and `FragmentCache` true LRU eviction + singleflight miss-coalescing. Preserve `#![forbid(unsafe_code)]`, `DEFAULT_MAX_DEPTH = 64`, `SharedUtf8(Bytes)`, and zero `serde` dependencies. Resolve `codec/E1.F1` and `codec/E1.F2` in `followups.md`.

**Handoff:** Consumed by `rpc/protoarc-rpc` (`RestJson` content negotiation across `application/json`, `application/yaml`, `application/toml`, `application/x-protobuf` and `FragmentCache` fan-out). Pass `cargo test -p protoarc-codec --offline` and `cargo test --workspace --offline` and record evidence in `effort.md`.
