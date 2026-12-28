# protoarc-arcstar

Schema options, lowering descriptors, canonical schema and lowering roots, and shared decoder primitives for ProtoArc's non-protobuf binary commitment stack (ASN.1 DER, C memory layouts, and layered packet dissection).

## What It Provides

- Generated `protoarc.arcstar.v0` and `arc` option and lowering types from `proto/protoarc/{arcstar,arcstar_lowering,arcstar_dissect,arc}.proto` (extensions 50871–50874 and short `arc.*` 50880–50891, 50894–50896).
- Deterministic `schema_root`, `lowering_root`, and `check_lowering_root` supporting schemas that combine ProtoArc options (50401–50403) with ArcStar options.
- Shared decoder and provenance types (`Decoded`, `Span`, `StarPath`, `Refusal`, `ByteSource`) plus lossless bidirectional conversion between `RangeProof` and no-std `protoarc_rule::ByteRangeProof`.

See the [ArcStar Specification](../../docs/arcstar-spec.md).
