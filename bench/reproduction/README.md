# ProtoArc Paper Micro-Reproduction Suite

Standalone, zero-external-harness benchmark reproducing the five core quantitative results of the **ProtoArc v0.3 Technical Paper** (`paper/protoarc.pdf`) using only `protoarc`, `prost`, and `buffa`:

1. **Headline Crossover (§4, Figure 2):** Single-message 180 B control (`Prost`, `Buffa` borrowed view, `ProtoArc`) vs. $V=64$ retained versions of a 256 KB FHIR record (`Prost`, `Buffa`, `Root-COW`, `ProtoArc` Hot COW) with live retained heap measurement.
2. **Speculative Deferred Hashing (§4):** 64 speculative branches with `0`, `1`, `8`, or `64` committed SHA-256 roots.
3. **Selective Cold Hydration (§5):** Cold 256 KB record across 1%, 10%, 25%, 50%, 100% visibility (`Prost` decode-redact-encode vs. `ProtoArc::select_hydrating` untrusted/trusted) with 0-byte canonical wire verification.
4. **Compact 16-Way `MerkleMap` (§7.2):** 1,024-key map, 64 concurrent forks ($U=1$ and $U=8$ updates, SHA-256 and deferred).
5. **`PARC3` v1 $\to$ `PARC3` v2 Profile Evolution (Appendix A):** 256-account `ChainState` (`sibling_scalar`, `fork_u1`, `fork_u8`) and 256 KB FHIR (`sibling_scalar`, `nested_section`) comparing `MapScheme::Inline` (`0x0F`) vs. `MapScheme::Radix16V1 { threshold: 16 }` (`0x12`) with 0-byte canonical wire parity.

## Run

```bash
cd bench/reproduction
cargo run --release
```

> **Note:** This standalone crate reproduces the paper's core micro-benchmarks with zero external harness dependencies. The full 741-trial benchmark suite (including the 1M-op Twitter Cache Trace replay, Memcached/ConnectRPC serving, AWS Cedar stateful authorization, Commonware QMDB integration, and provenance bundle tooling) will be released with Quneiform later.
