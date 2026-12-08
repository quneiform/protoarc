---
kind: plan
work_item: rpc
status: draft
tasks:
  - id: E1.0.1-rpc-framing-and-fragment-fanout
    depends_on: []
    gate: "codec/yaml-toml-codecs, rpc-async-transport"
    write_scope: ["crates/protoarc-rpc/**", "Cargo.toml"]
competes_with: ""
---

# rpc · Execution plan (`protoarc-rpc`)

Read [the technical architecture](../../../polyglot/architecture.md) and [the polyglot roadmap](../../../polyglot/roadmap.md). Dependencies, write scope, and external gates are recorded in frontmatter; criteria and test plans live in the effort directory below.

- [E1.0.1-rpc-framing-and-fragment-fanout](../../../polyglot/stories/layer2-protoarc-rpc/efforts/E1.0.1-rpc-framing-and-fragment-fanout/effort.md)

## Integration and closeout

Wait for `codec/yaml-toml-codecs` (`CodecId`, YAML/TOML codecs, `FragmentCache` LRU + singleflight). Verify `cargo test -p protoarc-rpc --all-features --offline` and `cargo test --workspace --offline` (preserving `#![forbid(unsafe_code)]` and zero new `Cargo.lock` dependencies). Rename `proposed-protoarc-rpc/` to `E<group>/`, update `E1.*` placeholders, close `E1.F1`/`E1.F2` in [followups.md](../followups.md), and write `E<group>-evaluation.md`.
