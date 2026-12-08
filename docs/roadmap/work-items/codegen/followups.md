---
kind: issues
work_item: codegen
status: draft
---

# codegen · Follow-ups and issues

Prefix each ID with the tentative group (`E1.F*`) until the step claims its group number. See [the technical architecture](../../polyglot/architecture.md) and [proposed-polyglot-codegen/plan.md](proposed-polyglot-codegen/plan.md).

| ID | Kind and status | Question, issue or next action | Owner or upstream issue | Affected effort and closure condition |
|---|---|---|---|---|
| E1.F1 | Deferred work · open | Extend `protoarc-build::Config` with Zig, C++, and TypeScript emitters over `protoarc-c` ABI v3 (`ProtoarcPathStep` constants, typed accessors/setters, and `PROTOARC_ERR_NOT_CONTIGUOUS` copy fallback via `protoarc_view_read_bytes_into`) without invoking external compilers inside `protoarc-build`. | implementer | `E1.0.1-zig-cpp-ts-codegen` (unblocks `bindings/zig-bridge`, `bindings/cpp-bridge`, `bindings/ts-bridge`); closed when golden tests and `mcp_v1`/`acp_v1` compilation checks pass. |
