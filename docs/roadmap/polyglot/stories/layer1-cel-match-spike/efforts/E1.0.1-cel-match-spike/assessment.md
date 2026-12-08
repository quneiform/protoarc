---
kind: assessment
work_item: cel
effort: E1.0.1-cel-match-spike
---

# cel · E1.0.1-cel-match-spike · Assessment

Assessed from [effort.md](effort.md) before scheduling in [plan.md](../../../../../work-items/cel/proposed-cel-match-spike/plan.md).

| Question | Assessment |
|---|---|
| Architectural fit | Directly tests how `cel-core` (`0.5.1`) and `BuffaProtoRegistry` fit Rust compile-time checking without breaking `protoarc-build`'s zero-proc-macro convention or `--offline` builds. |
| Major friction or mismatch | `Cargo.lock` currently targets zero proc-macro heavyweights unless already transitive via workspace crates; furthermore, Rust proc-macros execute with `CARGO_MANIFEST_DIR` and cannot reliably read arbitrary `$OUT_DIR` paths unless passed via `env!("OUT_DIR")` token expansion or build-script wiring. |
| Impact and options | Option A (`protoarc-cel-macros` proc-macro) offers inline expressions anywhere; Option B (`build.rs` + `macro_rules!`) keeps zero proc-macros and works cleanly with `$OUT_DIR`-generated `FileDescriptorSet`s (`CEL_EXPR_FDS`). |
| Decision and validation | Run the bounded spike first to verify `Cargo.lock` proc-macro crates, `$OUT_DIR` descriptor loading, and `rustc` compile-fail spans before scheduling `cel-match-macro`. |
| Planning consequence | Proceed immediately in parallel with `yaml-toml-codecs` and `mmap-reader-spike`. Gates `cel-match-macro` via `cel/E1.F1` (`cel-macro-boundary`). |
