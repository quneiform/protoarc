# ProtoArc Documentation Index

| Document | Scope | Status |
|---|---|---|
| [README.md](../README.md) | Overview, operational profiles, benchmark summary, quick start, and workspace layout | Current (0.8.0) |
| [ProtoArc 0.8 Developer Guide](protoarc-08-guide.md) | Cold sub-value byte-range reads and patches, no-std update witnesses, unified codegen structural sharing, Radix-16 select parity, promoted ArcStar crates, declarative cut-bound derived indexes, and cross-worker shared block pool | Current (0.8.0) |
| [ArcStar Specification](arcstar-spec.md) | Normative specification for descriptor and lowering roots (options 50871 and 50872), strict ASN.1 DER, ABI and explicit-offset C structure layouts, and sub-page byte-range proofs | Normative (0.8.0) |
| [ProtoArc 0.7 Developer Guide](protoarc-07-guide.md) | Byte ranges on field paths and masks, FieldByteRangeProof, Radix-16 field and absence proofs, safe mask annotation maps, FunctorDemand, DerivedCache, vectorized masked maps, and EVM/ABCI views | Shipped (0.7) |
| [ProtoArc 0.7 Algebra & Disclosure Spec](protoarc-07-algebra-spec.md) | Formal specification of the 3-level product poset, four algebraic classes, Möbius inversion, FunctorDemand soundness, TreeHash commutativity, Disclosure Laws D1–D9, and fail-closed byte-range boundaries | Normative (0.7) |
| [protoarc-view README](../crates/protoarc-view/README.md) | Traced views and lenses over opaque bytes (`InTree`, `ColdInTree`, `Pages`, `Derived`), built-in decoders (HTTP, form, Base64, RLP, SSZ, JSON, Celestia), minimal patching, and three-region disclosure audits | Current (0.8.0) |
| [protoarc-view Specification](protoarc-view-spec.md) | Formal specification of traced views and lenses, the six universal decoder laws, and three-region disclosure honesty | Normative (0.7+) |
| [ProtoArc 0.6 Mask Algebra Spec](protoarc-06-mask-algebra.md) | Open four-class mask algebra design, option 50402, committed mask trees, exposure tracking, hydration demand, and regional holds | Shipped (0.6) |
| [ProtoArc 0.6 Developer Guide](protoarc-06-guide.md) | Practical recipes for choosing algebraic classes, Tier 1 protobuf product algebras, Tier 2 custom combiners, read ceilings, and differencing | Shipped (0.6) |
| [ProtoArc 0.5 Developer Guide](protoarc-05-guide.md) | Storage providers (Mem, Redb, SQLite, Fjall, ProtectedSlabProvider), holds and closed-index reclamation, transfer, CasArena epochs, ordered and Morton maps, and zkVM integration | Shipped (0.5) |
| [Core Architecture Spec](../SPEC.md) | Core architecture, PFD1 deltas, and PARC3 v2 format overview | Shipped (0.4+) |
| [PARC3 Wire & Hash Grammar](../crates/protoarc-rule/SPEC.md) | Byte-level protoarc:v3 grammar (PA3/PH3 blocks, PARC3 v1/v2, PATD v2/v3) and deterministic test vectors | Normative |
| [TLA+ Formal Models](../proofs/tla/README.md) | Six TLC-verified TLA+ safety models (storage lifecycle, CasArena, WAL/PASG slabs, ordered indexes, memory branching, and region singleflight) plus 18 bug-injection controls | Verified (0.8.0) |
| [Lean 4 Disclosure Proofs](../proofs/ProtoArcDisclosure.lean) | Machine-checked Lean 4 disclosure non-interference, incremental homomorphism, and Radix-16 path-binding proofs (zero sorry) | Verified (0.4+) |
| [Changelog](../CHANGELOG.md) | Release history from 0.4.0 through 0.8.0 | Current (0.8.0) |
