---
kind: brief
work_item: cel
effort: E1.0.1-cel-match-macro
---

# cel · E1.0.1-cel-match-macro · Brief

Read [the technical architecture](../../../../architecture.md), [effort.md](effort.md), [assessment.md](assessment.md), and [followups.md](../../../../../work-items/cel/followups.md). Task order and `write_scope` live in [plan.md](../../../../../work-items/cel/proposed-cel-match-macro/plan.md).

**Agent brief:** **Wait for `cel-match-spike` to settle `cel/E1.F1` (`cel-macro-boundary`) before starting.** Implement `cel_match!(msg, schema_or_descriptor_ref, "expr" => arm, ..., _ => default)` using the spike-selected boundary (either `build.rs` + `macro_rules!` or `crates/protoarc-cel-macros`). Type-check every arm predicate at compile time against `FileDescriptorProto` via `BuffaProtoRegistry` + `cel_core::Env::compile`, enforce `bool` return types, and lower valid arms to `ProtoArcMessageValue` / `NodeView` evaluation. Resolve `cel/E1.F2`.

**Handoff:** Pass `cargo test -p protoarc-cel --offline` (including `compile_fail` doctests for unknown fields, type mismatches, and non-bool arms) and update `effort.md` + `followups.md`.
