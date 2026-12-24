# ProtoArc Documentation Index

| Document | Scope | Status |
|---|---|---|
| **[`README.md`](../README.md)** | Overview, quick start, verified `v0.5.1` macOS/Linux & 3-way PQ zkVM benchmarks, workspace architecture | Current (`0.6.0-dev`) |
| **[`docs/protoarc-06-mask-algebra.md`](protoarc-06-mask-algebra.md)** | Normative ProtoArc 0.6 design spec: open 4-class mask algebras, `proto/protoarc/mask_algebra.proto`, `CommittedMaskTree`, Path/Value/Version exposure, `HydrationDemand`, regional Holds, and Qune admission / partial-unpacking roadmap | Draft (`0.6`) |
| **[`docs/protoarc-06-guide.md`](protoarc-06-guide.md)** | Practical developer guide for ProtoArc 0.6: choosing algebraic classes, writing Tier 1 `.proto` product algebras, registering Tier 2 custom computations, and integrating `HydrationDemand`, `ReadCeiling`, SDC differencing, and admission overlap | Draft (`0.6`) |
| **[`docs/protoarc-05-guide.md`](protoarc-05-guide.md)** | ProtoArc 0.5 developer guide: `StorageProvider`s (`Mem`, `Redb`, `SQLite`, `Fjall`, `ProtectedSlabProvider`), Holds & closed-index reclamation, `transfer`, `CasArena`/`EpochScope`, 1D ordered & 2D–4D Morton maps, and supported PQ zkVMs (`Jolt Akita`, `Jolt Whiteout`, `Open Magnetar`) | Shipped (`0.5.1`) |
| **[`SPEC.md`](../SPEC.md)** | Core architecture & `PFD1` / `PARC3 v2` format specification | Shipped (`0.4+`) |
| **[`crates/protoarc-rule/SPEC.md`](../crates/protoarc-rule/SPEC.md)** | Byte-level `protoarc:v3` grammar (`PA3*`, `PH3*`, `PARC3` v1/v2, `PATD` v2/v3) and deterministic test vectors | Normative |
| **[`proofs/tla/README.md`](../proofs/tla/README.md)** | Four TLC-verified TLA+ storage, `CasArena`, WAL/PASG, and ordered-index safety models + bug-injection configs | Verified (`0.5`) |
| **[`proofs/ProtoArcDisclosure.lean`](../proofs/ProtoArcDisclosure.lean)** | Lean 4 algebraic disclosure specification and `Radix16V1` path-binding proof (`0 sorry`) | Verified (`0.4+`) |
| **[`CHANGELOG.md`](../CHANGELOG.md)** | Release history (`v0.4.0` → `v0.5.1`) | Current |
