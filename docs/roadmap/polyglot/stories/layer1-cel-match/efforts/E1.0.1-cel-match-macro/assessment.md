---
kind: assessment
work_item: cel
effort: E1.0.1-cel-match-macro
---

# cel · E1.0.1-cel-match-macro · Assessment

Assessed from [effort.md](effort.md) before scheduling in [plan.md](../../../../../work-items/cel/proposed-cel-match-macro/plan.md).

| Question | Assessment |
|---|---|
| Architectural fit | Extends `crates/protoarc-cel` (`BuffaProtoRegistry`, `ProtoArcMessageValue`, `CelProgram`) with compile-time arm validation so invalid CEL routes cannot ship to runtime. |
| Major friction or mismatch | Crate boundary (`crates/protoarc-cel-macros` proc-macro vs `build.rs` + `macro_rules!`) is unresolved until `cel-match-spike` runs; `trybuild` is not currently in `Cargo.lock` so `compile_fail` Rust doctests are the zero-dependency offline verification path. |
| Impact and options | Keeping the implementation mechanism `negotiable` avoids writing throwaway proc-macro plumbing before `$OUT_DIR` and `Cargo.lock` constraints are verified. |
| Decision and validation | Block execution on `cel/E1.F1` (`cel-macro-boundary`); validate compile-time errors via `compile_fail` doctests (`cargo test -p protoarc-cel --doc --offline`) and runtime parity via `CelProgram::eval`. |
| Planning consequence | Gated on `cel-match-spike`; do not start until `cel/E1.F1` is resolved in [followups.md](../../../../../work-items/cel/followups.md). |
