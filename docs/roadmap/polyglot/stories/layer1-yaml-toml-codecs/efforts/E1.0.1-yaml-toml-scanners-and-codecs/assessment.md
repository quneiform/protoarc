---
kind: assessment
work_item: codec
effort: E1.0.1-yaml-toml-scanners-and-codecs
---

# codec · E1.0.1-yaml-toml-scanners-and-codecs · Assessment

Assessed from [effort.md](effort.md) before scheduling in [plan.md](../../../../../work-items/codec/proposed-yaml-toml-codecs/plan.md).

| Question | Assessment |
|---|---|
| Architectural fit | Fits cleanly into `crates/protoarc-codec` using the existing `JsonScanner<'a>` (`Cow<'a, str>`), `SharedUtf8`, `buffa_reflect::MessageDescriptor`, and `FragmentCache` patterns, plus `protoarc_tree::ColdView` / `ChunkReader` for lazy cold reads. |
| Major friction or mismatch | (1) `CodecId` (`crates/protoarc-codec/src/lib.rs:62-66`) is currently exhaustive; adding `Yaml`/`Toml` and `#[non_exhaustive]` is a semver-visible change for any external exhaustive `match`. (2) `FragmentCache` (`src/lib.rs:152-192`) currently uses `BTreeMap` and evicts `keys().next()` (smallest `TreeHash`), and invokes `encode()` outside the write lock without coalescing concurrent misses. (3) TOML `OffsetDateTime`/`LocalDate*` and `nan`/`inf` have no direct JSON `Value` equivalents. |
| Impact and options | Marking `CodecId` `#[non_exhaustive]` now prevents repeated breaking changes when future adapters land. For TOML datetimes and `NaN`/`Inf`, strict error in `google.protobuf.Value` dynamic mode (with `google.protobuf.Timestamp` or RFC 3339 string support in typed mode) preserves canonical `TreeHash` parity with JSON/YAML without silent semantic drift. |
| Decision and validation | Implement strict YAML 1.2 core schema (rejecting anchors/aliases, custom tags, multi-doc, YAML 1.1 `yes`/`no`, duplicate keys) and TOML v1.0 with explicit `NaN`/`Inf`/datetime rules (`codec/E1.F1`, `codec/E1.F2`), bounded `O(1)` LRU + singleflight in `FragmentCache`, and `ColdView` streaming encoders. Validate via `cargo test -p protoarc-codec --offline`. |
| Planning consequence | Proceed immediately; no upstream gates. Can run in parallel with `cel-match-spike` and `mmap-reader-spike`. Record policy resolutions in [followups.md](../../../../../work-items/codec/followups.md). |
