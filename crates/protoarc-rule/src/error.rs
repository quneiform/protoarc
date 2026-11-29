use core::fmt;

/// Errors returned by `protoarc-rule` encoding, decoding, hashing, and witness verification.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleError {
    /// Unexpected end of input while decoding a block or body.
    UnexpectedEof,
    /// Trailing bytes remained after decoding a complete block or body.
    TrailingBytes,
    /// Invalid 4-byte block magic prefix.
    InvalidMagic,
    /// Unknown `NodeKind` tag byte.
    InvalidNodeKind(u8),
    /// Unknown `HashAlgorithm`, zero `AlgorithmId`, or mismatched child `AlgorithmId`.
    InvalidAlgorithmId(u8),
    /// Unknown `FieldKindTag` byte.
    InvalidFieldKindTag(u8),
    /// Unknown `MapKey` tag byte.
    InvalidMapKeyTag(u8),
    /// Unknown or invalid `WireType` byte.
    InvalidWireType(u8),
    /// Invalid boolean byte (`>= 2`).
    InvalidBoolByte(u8),
    /// Invalid UTF-8 in a string field or map key.
    InvalidUtf8,
    /// Varint exceeded 64-bit / 32-bit range or was non-minimal.
    NonCanonicalVarint,
    /// Length or count exceeded the remaining input or `usize` range.
    LengthOverflow,
    /// Invalid protobuf field number (`0`).
    InvalidFieldNumber(u32),
    /// Field numbers were not strictly ascending.
    NonAscendingFieldNumber { prev: u32, got: u32 },
    /// Map keys were not uniform in variant type.
    NonUniformMapKeyType,
    /// Map keys were not strictly ascending.
    NonAscendingMapKey,
    /// Nested collection (`Repeated` or `Map` inside `Repeated` or `Map`).
    NestedCollection,
    /// Nesting depth exceeded the configured limit.
    MaxDepthExceeded(usize),
    /// Unknown field raw payload did not match its `WireType`.
    InvalidUnknownPayload(u8),
    /// Invalid `ChunkTreeConfig` parameter (`chunk_size == 0` or `arity < 2`).
    InvalidChunkConfig,
    /// Digest slice length did not match expected algorithm output length.
    InvalidDigestLength { expected: usize, got: usize },
    /// Output sink capacity was exceeded.
    BufferOverflow,
    /// Stored block digest did not match the expected hash.
    BlockDigestMismatch,
    /// Field count or unknown count mismatch during encoding.
    CountMismatch,
    /// Update witness failed validation against the prior root or structural invariants.
    WitnessMismatch,
    /// Invalid collection root arguments (e.g. `len == 0` with `Some(root)` or `len > 0` with `None`).
    InvalidCollectionRoot,
    /// A stored block of another commitment format, recognised by its magic (format v2's
    /// `PAB3`, `PABB`, `PABL`, `PABN` and `PABR`). This reader reads format v3.
    UnsupportedFormatVersion { version: u8 },
    /// A list above the inline threshold holds both message and non-message elements, which
    /// a list collection cannot commit (its leaves are either messages or value chunks).
    MixedCollection,
    /// A list collection block, proof or length disagrees with the shape that its length and
    /// leaf kind fix (child counts, sibling counts, chunk sizes, or a length at or below the
    /// inline threshold).
    InvalidCollectionShape,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnexpectedEof => write!(f, "unexpected end of block input"),
            Self::TrailingBytes => write!(f, "trailing bytes in block"),
            Self::InvalidMagic => write!(f, "invalid block magic"),
            Self::InvalidNodeKind(k) => write!(f, "invalid node kind {k}"),
            Self::InvalidAlgorithmId(id) => write!(f, "invalid hash algorithm id {id}"),
            Self::InvalidFieldKindTag(t) => write!(f, "unknown value tag {t}"),
            Self::InvalidMapKeyTag(t) => write!(f, "unknown map key tag {t}"),
            Self::InvalidWireType(wt) => write!(f, "invalid wire type {wt}"),
            Self::InvalidBoolByte(b) => write!(f, "invalid bool byte {b}"),
            Self::InvalidUtf8 => write!(f, "invalid utf-8"),
            Self::NonCanonicalVarint => write!(f, "non-canonical or overflowing varint"),
            Self::LengthOverflow => write!(f, "length or count exceeds remaining bytes"),
            Self::InvalidFieldNumber(n) => write!(f, "invalid field number {n}"),
            Self::NonAscendingFieldNumber { prev, got } => {
                write!(
                    f,
                    "field numbers must be strictly ascending (got {got} after {prev})"
                )
            }
            Self::NonUniformMapKeyType => write!(f, "map keys must have a uniform key type"),
            Self::NonAscendingMapKey => write!(f, "map keys must be strictly ascending"),
            Self::NestedCollection => write!(f, "nested collections are not valid protobuf"),
            Self::MaxDepthExceeded(limit) => write!(f, "nesting depth exceeded limit ({limit})"),
            Self::InvalidUnknownPayload(wt) => {
                write!(f, "unknown field payload invalid for wire type {wt}")
            }
            Self::InvalidChunkConfig => write!(f, "invalid chunk tree configuration"),
            Self::InvalidDigestLength { expected, got } => {
                write!(f, "digest length mismatch: expected {expected}, got {got}")
            }
            Self::BufferOverflow => write!(f, "output buffer capacity exceeded"),
            Self::BlockDigestMismatch => write!(f, "stored block digest mismatch"),
            Self::CountMismatch => write!(f, "encoded element count mismatch"),
            Self::WitnessMismatch => write!(f, "update witness failed verification"),
            Self::InvalidCollectionRoot => write!(f, "invalid collection root len/hash pair"),
            Self::UnsupportedFormatVersion { version } => write!(
                f,
                "block is commitment format v{version} (read from its magic); this reader reads format v3"
            ),
            Self::MixedCollection => write!(
                f,
                "a list collection holds either messages or non-message values, not both"
            ),
            Self::InvalidCollectionShape => {
                write!(
                    f,
                    "list collection does not match the shape its length fixes"
                )
            }
        }
    }
}

impl core::error::Error for RuleError {}
