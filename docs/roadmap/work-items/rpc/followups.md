---
kind: issues
work_item: rpc
status: draft
---

# rpc · Follow-ups and issues

Prefix each ID with the tentative group (`E1.F*`) until each step claims its group number. See [the technical architecture](../../polyglot/architecture.md), [proposed-protoarc-rpc/plan.md](proposed-protoarc-rpc/plan.md), and [proposed-mmap-cache-demo/plan.md](proposed-mmap-cache-demo/plan.md).

| ID | Kind and status | Question, issue or next action | Owner or upstream issue | Affected effort and closure condition |
|---|---|---|---|---|
| E1.F1 | Decision · open | Settle `rpc-async-transport`: keep `crates/protoarc-rpc` core strictly sans-I/O + `std-server` (`std::net::TcpListener`) by default so `Cargo.lock` requires zero async crates (`tokio`/`hyper`/`h2`/`tonic`), deferring `async-http2` to an explicit opt-in feature. | implementer | `E1.0.1-rpc-framing-and-fragment-fanout`; closed when `protoarc-rpc` ships sans-I/O + `std-server` passing `--offline`. |
| E1.F2 | Deferred work · open | Implement `RestJson` `ETag: "<alg>:<hex>"` / `If-None-Match` (`304 Not Modified` prior to node traversal) and `Accept` content negotiation across `Json`/`Yaml`/`Toml`/`ProtoWire` sharing `FragmentCache` `Bytes`. | implementer | `E1.0.1-rpc-framing-and-fragment-fanout`; closed when `etag_and_fanout` tests verify `304` with zero encodes and `a.as_ptr() == b.as_ptr()`. |
| E1.F3 | Deferred work · open | Deliver 5-process cross-process `mmap` demo (Writer + Rust REST + Zig JSON-RPC + C++ gRPC over self-contained HTTP/2-TCP + TypeScript client) gated on `tree/E1.F2` (`mmap-manifest-protocol`). | implementer | `E1.0.1-mmap-multi-process-demo`; closed when 5-process harness verifies `mprotect(PROT_WRITE) == EACCES`, shared OS pages, and `304 Not Modified`. |
