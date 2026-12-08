---
kind: story
work_item: cel
id: layer1-cel-match
name: "Compile-time type-checked cel_match! macro over ProtoArc messages"
consumer: application-author
acceptance: [E1.A1, E1.A2]
invest:
  independent: "Depends on cel-match-spike settling cel-macro-boundary and existing protoarc-cel (BuffaProtoRegistry, ProtoArcMessageValue, CelProgram, cel_core 0.5.1)."
  negotiable: "Exact macro implementation mechanism (proc-macro crate vs build.rs + macro_rules!) and descriptor-reference argument form remain explicitly negotiable and gated on cel-match-spike's finding."
  valuable: "Application authors can branch on CEL predicates over ProtoArc messages with Rust compile-time field/type checking and zero runtime parsing overhead."
  estimable: "One cohesive landing in crates/protoarc-cel (plus optional helper crate only if cel-match-spike selects proc-macro), assuming cel-core 0.5.1 Env::compile type-checking."
  testable: "Compile-fail doctests or trybuild tests verify invalid CEL arms fail Rust compilation, and runtime tests verify parity with CelProgram::eval over ProtoArcMessageValue."
competes_with: ""
retroactive: false
---

# Polyglot · `cel_match!` Compile-Time CEL · Story

**Gated on [layer1-cel-match-spike](../layer1-cel-match-spike/story.md) (`cel-macro-boundary`).** The exact crate/macro mechanism (proc-macro vs `build.rs` + `macro_rules!`) is `negotiable` until `cel-match-spike` records its decision. See [the methodology README](../../../README.md) and [the polyglot roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | Given `cel_match!` arms over `mcp.v1.ToolResult` or `acp.v1.SessionUpdate`, unknown field names, type mismatches, and non-`bool` arm expressions fail Rust compilation with a diagnostic naming the offending CEL arm. |
| E1.A2 | Given valid `cel_match!` arms and an immutable `ProtoArc` message, `cel_match!` evaluates arms in order via `ProtoArcMessageValue` / `NodeView` with first-match short-circuiting and returns results identical to `CelProgram::eval`. |

## Efforts

- [E1.0.1-cel-match-macro](efforts/E1.0.1-cel-match-macro/effort.md)
