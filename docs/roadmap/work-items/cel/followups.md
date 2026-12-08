---
kind: issues
work_item: cel
status: draft
---

# cel · Follow-ups and issues

Prefix each ID with the tentative group (`E1.F*`) until each step claims its group number. See [the technical architecture](../../polyglot/architecture.md), [proposed-cel-match-spike/plan.md](proposed-cel-match-spike/plan.md), and [proposed-cel-match-macro/plan.md](proposed-cel-match-macro/plan.md).

| ID | Kind and status | Question, issue or next action | Owner or upstream issue | Affected effort and closure condition |
|---|---|---|---|---|
| E1.F1 | Decision · open | Settle `cel-macro-boundary`: choose between a `crates/protoarc-cel-macros` proc-macro reading descriptors vs `build.rs` descriptor pre-checking + `macro_rules!` for `$OUT_DIR` (`CEL_EXPR_FDS`) and offline sandbox compatibility. | implementer | `E1.0.1-cel-match-spike` (gates `E1.0.1-cel-match-macro`); closed when spike records its decision and prototype evidence. |
| E1.F2 | Deferred work · open | Deliver `cel_match!` compile-time type-checking and `ProtoArcMessageValue` / `NodeView` lowering once `E1.F1` is settled, keeping `compile_fail` tests zero-dependency (`--offline`). | implementer | `E1.0.1-cel-match-macro`; closed when `compile_fail` doctests and `CelProgram::eval` parity tests pass offline. |
