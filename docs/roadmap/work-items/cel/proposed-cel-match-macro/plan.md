---
kind: plan
work_item: cel
status: draft
tasks:
  - id: E1.0.1-cel-match-macro
    depends_on: []
    gate: "cel/cel-match-spike, cel-macro-boundary"
    write_scope: ["crates/protoarc-cel/**"]
competes_with: ""
---

# cel · Execution plan (`cel-match-macro`)

Read [the technical architecture](../../../polyglot/architecture.md) and [the polyglot roadmap](../../../polyglot/roadmap.md). Note: `write_scope` is negotiable pending `cel-match-spike` (`cel-macro-boundary`) if a separate `crates/protoarc-cel-macros` crate is selected.

- [E1.0.1-cel-match-macro](../../../polyglot/stories/layer1-cel-match/efforts/E1.0.1-cel-match-macro/effort.md)

## Integration and closeout

Wait until `cel/E1.F1` is closed by `cel-match-spike`. Verify `cargo test -p protoarc-cel --offline` (unit + `compile_fail` doctests) and `cargo test --workspace --offline`. Rename `proposed-cel-match-macro/` to `E<group>/`, update `E1.*` placeholders, close `E1.F2` in [followups.md](../followups.md), and write `E<group>-evaluation.md`.
