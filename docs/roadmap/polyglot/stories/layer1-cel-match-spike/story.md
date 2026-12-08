---
kind: story
work_item: cel
id: layer1-cel-match-spike
name: "Spike: compile-time cel_match! boundary (proc-macro vs build.rs + macro_rules!)"
consumer: maintainer
acceptance: [E1.A1, E1.A2]
invest:
  independent: "Depends only on existing protoarc-cel (BuffaProtoRegistry, CEL_EXPR_FDS, cel_core 0.5.1, ProtoArcMessageValue) and protoarc-build; no upstream changes required."
  negotiable: "Whether to keep a prototype crate or discard prototype scaffolding after recording the boundary decision for cel-match-macro."
  valuable: "Maintainers and downstream crate authors settle cel-macro-boundary with concrete evidence on compile-time error reporting, $OUT_DIR descriptor paths, and offline sandboxed builds before committing to a public cel_match! API."
  estimable: "Time-bounded 1-day investigation comparing a minimal proc-macro prototype against a build.rs + macro_rules! prototype over mcp_v1.proto and CEL_EXPR_FDS."
  testable: "Observed via recorded benchmark/ergonomics findings and throwaway prototype compilation tests covering valid arms, invalid field diagnostics, and $OUT_DIR descriptor resolution under cargo test --offline."
competes_with: ""
retroactive: false
---

# Polyglot · Spike: `cel_match!` Compile-Time Boundary · Story

This is a dedicated spike story preceding [layer1-cel-match](../layer1-cel-match/story.md). Its deliverable is a recorded finding settling `cel-macro-boundary`. See [the methodology README](../../../README.md) and [the polyglot roadmap](../../roadmap.md).

## Acceptance criteria

| ID | Observable pass condition |
|---|---|
| E1.A1 | A written architectural comparison records how proc-macro (`crates/protoarc-cel-macros`) vs `build.rs` descriptor codegen + `macro_rules!` behave on `$OUT_DIR`-generated descriptors (like `CEL_EXPR_FDS`), `CARGO_MANIFEST_DIR`-relative `.fds` files, and offline sandboxed builds. |
| E1.A2 | Minimal prototype checks demonstrate compile-time span/diagnostic quality for valid CEL arms, unknown fields, type mismatches, and non-bool arm guards over `mcp.v1.ToolResult`, selecting one mechanism to unblock `cel-match-macro`. |

## Efforts

- [E1.0.1-cel-match-spike](efforts/E1.0.1-cel-match-spike/effort.md)
