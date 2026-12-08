---
kind: issues
work_item: codec
status: draft
---

# codec · Follow-ups and issues

Prefix each ID with the tentative group (`E1.F*`) until the step starts and claims its group number. See [the technical architecture](../../polyglot/architecture.md) and [proposed-yaml-toml-codecs/plan.md](proposed-yaml-toml-codecs/plan.md).

| ID | Kind and status | Question, issue or next action | Owner or upstream issue | Affected effort and closure condition |
|---|---|---|---|---|
| E1.F1 | Decision · open | Define TOML v1.0 edge-case policy for `NaN`/`Inf` floats and `OffsetDateTime`/`LocalDateTime`/`LocalDate`/`LocalTime` values in typed vs dynamic `google.protobuf.Value` modes so JSON/YAML/TOML `TreeHash` parity stays unambiguous. | implementer | `E1.0.1-yaml-toml-scanners-and-codecs`; closed when `typed_toml` / `dynamic_toml` document and test the chosen behavior. |
| E1.F2 | Issue · open | Replace `FragmentCache` `BTreeMap::keys().next()` eviction (`crates/protoarc-codec/src/lib.rs:185`) with true LRU eviction + singleflight miss-coalescing, and add `#[non_exhaustive]` to `CodecId`. | implementer | `E1.0.1-yaml-toml-scanners-and-codecs`; closed when LRU eviction, singleflight barrier test, and `#[non_exhaustive]` `CodecId` land and pass `cargo test --workspace --offline`. |
