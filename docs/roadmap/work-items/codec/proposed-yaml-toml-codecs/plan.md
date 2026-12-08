---
kind: plan
work_item: codec
status: draft
tasks:
  - id: E1.0.1-yaml-toml-scanners-and-codecs
    depends_on: []
    gate: ""
    write_scope: ["crates/protoarc-codec/**"]
competes_with: ""
---

# codec · Execution plan (`yaml-toml-codecs`)

Read [the technical architecture](../../../polyglot/architecture.md) and [the polyglot roadmap](../../../polyglot/roadmap.md). Dependencies, write scope, and external gates are recorded in frontmatter; criteria and test plans live in the effort directory below.

- [E1.0.1-yaml-toml-scanners-and-codecs](../../../polyglot/stories/layer1-yaml-toml-codecs/efforts/E1.0.1-yaml-toml-scanners-and-codecs/effort.md)

## Integration and closeout

Single-effort group; verify `cargo test -p protoarc-codec --offline` and `cargo test --workspace --offline` (confirming `#![forbid(unsafe_code)]`, zero `serde` dependencies, `#[non_exhaustive]` `CodecId` compatibility across the workspace, and `ColdView` streaming parity). On completion, rename `proposed-yaml-toml-codecs/` to `E<group>/`, update `E1.*` placeholders, record resolved `E1.F1`/`E1.F2` rows in [followups.md](../followups.md), and write `E<group>-evaluation.md`.
