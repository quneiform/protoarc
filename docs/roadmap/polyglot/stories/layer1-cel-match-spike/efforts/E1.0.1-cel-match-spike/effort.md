---
kind: effort
work_item: cel
status: draft
id: E1.0.1-cel-match-spike
name: "Evaluate proc-macro vs build.rs + macro_rules! for cel_match!"
acceptance: [E1.A1, E1.A2]
spike:
  question: "Should cel_match! ship as a separate proc-macro crate (crates/protoarc-cel-macros) or via build.rs descriptor pre-compilation + macro_rules!?"
  risk: "A proc-macro that reads descriptor files at macro expansion time may struggle with $OUT_DIR-generated FileDescriptorSets (such as CEL_EXPR_FDS) and breaks protoarc-build's zero-proc-macro design; conversely, build.rs-only codegen might sacrifice inline call-site ergonomics."
  signal: "If build.rs + macro_rules! handles both $OUT_DIR and checked-in .fds paths with clear compile-time errors and zero new workspace proc-macro crates, choose build.rs + macro_rules!; if call-site ergonomics require inline string literals checked without build.rs wiring and CARGO_MANIFEST_DIR + OUT_DIR env resolution works cleanly offline, choose crates/protoarc-cel-macros."
  bound: "1 day (max 250 LOC throwaway prototype per option); stop and record finding once compile-fail diagnostics, $OUT_DIR ergonomics, and --offline sandboxing are measured."
  decision: "Settle cel-macro-boundary in docs/roadmap/work-items/cel/followups.md (E1.F1) and unblock cel-match-macro with the winning crate layout and macro signature."
  keep: "Keep the recorded finding in assessment.md and followups.md; discard throwaway spike code unless directly reusable in cel-match-macro."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-cel
competes_with: ""
retroactive: false
---

# cel · E1.0.1-cel-match-spike · Effort

This is a bounded **spike** effort. The consumer, acceptance criteria, and remaining INVEST fields are in [story.md](../../story.md). Track `cel-macro-boundary` (`E1.F1`) in [followups.md](../../../../../work-items/cel/followups.md). See [brief.md](brief.md) and [assessment.md](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| Comparative evaluation + recorded decision settling `cel-macro-boundary` (`E1.F1`) | implementer | <= 1 day; uses existing `cel-core 0.5.1`, `BuffaProtoRegistry`, `CEL_EXPR_FDS`, and `mcp_v1.proto` with `--offline` Cargo only |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | `CEL_EXPR_FDS` (`$OUT_DIR/cel_expr.fds` in `protoarc-cel/build.rs`) and compiled `mcp_v1.proto` `FileDescriptorSet` | Prototype both (a) a minimal proc-macro resolving `CARGO_MANIFEST_DIR` / `OUT_DIR` and (b) `build.rs` pre-checked CEL table + `macro_rules!`; run `cargo check -p protoarc-cel --offline` | Document exact behavior on `$OUT_DIR` resolution, incremental rebuild invalidation (`rerun-if-changed`), and workspace crate count/proc-macro dependency impact |
| E1.A2 | Sample match arms over `mcp.v1.ToolResult` (`"msg.is_error == false && msg.duration_ms < 500"`, `"msg.no_such_field == 1"`, `"msg.duration_ms"`) | Compile valid and invalid arms under both prototypes via `cargo test -p protoarc-cel --offline` | Capture exact `rustc` error messages for unknown field, type mismatch, and non-bool arm guard; record chosen winner in `followups.md` (`E1.F1`) |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| Pending (`proposed`) | Unrecorded | Pending spike execution |
