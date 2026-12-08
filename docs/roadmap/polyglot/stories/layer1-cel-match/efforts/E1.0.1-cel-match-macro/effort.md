---
kind: effort
work_item: cel
status: draft
id: E1.0.1-cel-match-macro
name: "Implement cel_match! compile-time CEL macro using spike-selected boundary"
acceptance: [E1.A1, E1.A2]
invest:
  small: "Single landing inside crates/protoarc-cel/** (or crates/protoarc-cel-macros/** if selected by cel-match-spike), preserving #![forbid(unsafe_code)]."
specs:
  - docs/roadmap/polyglot/architecture.md
  - crates/protoarc-cel
competes_with: ""
retroactive: false
---

# cel · E1.0.1-cel-match-macro · Effort

**Gated on `cel/cel-match-spike` (`cel-macro-boundary`); implementation mechanism is negotiable.** Small is in frontmatter; the consumer, acceptance criteria, and remaining INVEST fields are in [story.md](../../story.md). Track open questions in [followups.md](../../../../../work-items/cel/followups.md). See [brief.md](brief.md) and [assessment.md](assessment.md).

## Planned effort

| Expected outcome | Owner | Estimate and assumptions |
|---|---|---|
| Compile-time descriptor-checked `cel_match!` macro and runtime lowering to `ProtoArcMessageValue` / `NodeView` (following the mechanism selected in `cel-match-spike`) | implementer | 1 landing (~2-3 days) after `cel-match-spike` closes `E1.F1`; assumes `cel_core::Env::compile` + `BuffaProtoRegistry` offline |

## Test plan

| Criteria | Fixture and prerequisites | Entry point and steps | Expected observation and evidence to capture |
|---|---|---|---|
| E1.A1 | Compiled `FileDescriptorSet` for `crates/protoarc-codec/fixtures/mcp_v1.proto` and `acp_v1.proto`; `compile_fail` doctests (or `trybuild` if already offline) | Run `cargo test -p protoarc-cel --offline --doc` and `cargo test -p protoarc-cel --offline` with negative cases: unknown field `"msg.bogus == 1"`, type error `"msg.is_error + 1"`, and non-bool arm `"msg.duration_ms"` | Compilation fails for all three invalid CEL arms with clear error pointing to the arm expression; `#![forbid(unsafe_code)]` preserved |
| E1.A2 | `mcp.v1.ToolResult` (`is_error`, `duration_ms`, `tool_name`) and `acp.v1.SessionUpdate` (`phase`, `turn_seq`) `ProtoArc` trees | Run `cargo test -p protoarc-cel --offline -- cel_match` evaluating multi-arm `cel_match!` (including `_ => default` and overlapping true arms) and comparing against `CelProgram::eval` | First matching arm executes; fallback `_` triggers when all guards are false; outputs match `CelProgram::eval` across all fixtures |

## Actual work and evidence

| What changed | Actual effort if known | Verification and revision |
|---|---|---|
| Pending (`proposed`, gated on `cel-match-spike`) | Unrecorded | Pending `cargo test -p protoarc-cel --offline` |
