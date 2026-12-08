---
kind: brief
work_item: codegen
effort: E1.0.1-zig-cpp-ts-codegen
---

# codegen · E1.0.1-zig-cpp-ts-codegen · Brief

Read [the technical architecture](../../../../architecture.md), [effort.md](effort.md), [assessment.md](assessment.md), and [followups.md](../../../../../work-items/codegen/followups.md). Task order and `write_scope` live in [plan.md](../../../../../work-items/codegen/proposed-polyglot-codegen/plan.md).

**Agent brief:** Extending `crates/protoarc-build/src/lib.rs` (keeping `generate_to_string`, `compile`, `generate_projected_views_to_string`, and `compile_projected_views` untouched and preserving `#![forbid(unsafe_code)]` and zero proc-macros), add Zig, C++ (`std=c++17/20`), and TypeScript target emitters that walk `FileDescriptorSet` using the `pub(crate)` helpers in `lib.rs` (`MsgEntry`, `MapEntrySpec`, `field_has_explicit_presence`, `field_is_required_scalar`) and promoting `struct EnumInfo` (`crates/protoarc-build/src/projected.rs:100`, currently private to `projected.rs`) to `pub(crate)` to share it with the new emitters, generating typed view/draft wrappers over `protoarc-c` ABI v3 (`crates/protoarc-c/include/protoarc_c.h`). Ensure every generated `bytes`/`string` accessor handles both contiguous `ProtoarcSlice` zero-copy reads and `PROTOARC_ERR_NOT_CONTIGUOUS` multi-leaf fallback via `protoarc_view_read_bytes_into`. Resolve `codegen/E1.F1`.

**Handoff:** Consumed by `bindings/zig-bridge`, `bindings/cpp-bridge`, and `bindings/ts-bridge`. Verify `cargo test -p protoarc-build --offline` and record emitted header/module syntax checks in `effort.md`.
