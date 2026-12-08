---
kind: brief
work_item: cel
effort: E1.0.1-cel-match-spike
---

# cel · E1.0.1-cel-match-spike · Brief

Read [the technical architecture](../../../../architecture.md), [effort.md](effort.md), [assessment.md](assessment.md), and [followups.md](../../../../../work-items/cel/followups.md). Task order and `write_scope` live in [plan.md](../../../../../work-items/cel/proposed-cel-match-spike/plan.md).

**Agent brief:** Execute a bounded (<= 1 day) spike in `crates/protoarc-cel` comparing (a) a proc-macro crate `crates/protoarc-cel-macros` vs (b) `build.rs` descriptor pre-checking + `macro_rules!` for `cel_match!`. Specifically test `$OUT_DIR`-generated descriptors (`CEL_EXPR_FDS`), `CARGO_MANIFEST_DIR`-relative `.fds` files, `--offline` compilation (`proc-macro2`, `quote`, and `syn` are already present in `Cargo.lock`, whereas `trybuild` is absent so compile-fail verification should use `compile_fail` doctests), and compile-fail diagnostic quality on `mcp.v1.ToolResult`.

**Handoff:** Record the settled choice in `work-items/cel/followups.md` (`E1.F1`) and `assessment.md`. Do not merge throwaway prototype code unless the delivery effort `cel-match-macro` explicitly adopts it.
