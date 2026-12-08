---
kind: plan
work_item: cel
status: draft
tasks:
  - id: E1.0.1-cel-match-spike
    depends_on: []
    gate: ""
    write_scope: ["crates/protoarc-cel/**", "docs/roadmap/polyglot/stories/layer1-cel-match-spike/**"]
competes_with: ""
---

# cel · Execution plan (`cel-match-spike`)

Read [the technical architecture](../../../polyglot/architecture.md) and [the polyglot roadmap](../../../polyglot/roadmap.md). Dependencies, write scope, and external gates are recorded in frontmatter; criteria and test plans live in the effort directory below.

- [E1.0.1-cel-match-spike](../../../polyglot/stories/layer1-cel-match-spike/efforts/E1.0.1-cel-match-spike/effort.md)

## Integration and closeout

Bounded spike group; run prototype checks with `cargo test -p protoarc-cel --offline`, record the `cel-macro-boundary` decision (`E1.F1`) in [followups.md](../followups.md), discard throwaway code unless adopted by `cel-match-macro`, rename `proposed-cel-match-spike/` to `E<group>/`, and write `E<group>-evaluation.md`.
