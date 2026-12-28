# protoarc-der

Strict ASN.1 DER decoder, canonical encoder, and traced-view adapter for ProtoArc trees under ArcStar schemas and lowerings (`protoarc::der` behind the `der` feature).

## What It Provides

- `from_der` and `to_der`: strict DER decoding into canonical `ProtoNode` trees (rejecting non-minimal lengths, indefinite lengths, non-canonical booleans/integers, and unordered `SET OF` elements) and byte-identical round-trip encoding.
- `DerScheme` (`EncodingScheme` implementation) and `DerScheme::from_defaults` for deriving DER lowerings directly from annotated schemas.
- `protoarc_der::view` function: composes directly over protoarc-view byte sources (`InTree`, `ColdInTree`, `Pages`, `Derived`) to prove individual DER fields and X.509 extensions via `FieldByteRangeProof`.

See the [ArcStar Specification](../../docs/arcstar-spec.md) and [examples/arcstar](../../examples/arcstar/README.md).
