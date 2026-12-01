//! Commitment format v3 [`ProtoArcProfile`] descriptor (`core/E5.F42`).
//!
//! Pairs with **bare** v3 [`TreeHash`] roots (`(AlgorithmId, TreeHash)`, one per declared
//! algorithm) rather than wrapping node bytes or root hashes. Committing only the algorithm set
//! (`Q21`) via [`ProtoArcProfile::algorithm_set_digest`] preserves bare root invariance when extra
//! algorithms (e.g. BLAKE3 alongside SHA-256) are added (`Q20`).

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::chunk::ChunkTreeConfig;
use crate::collection::{COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD};
use crate::error::RuleError;
use crate::hasher::{HasherAlg, RuleHasher};
use crate::types::{AlgorithmId, RedactionMode, TreeHash};
use crate::varint::{read_varint_usize, varint_len_u64, write_varint_u64};
use crate::view::SliceSink;

/// Leading 5-byte magic of an encoded [`ProtoArcProfile`].
pub const PROFILE_MAGIC: &[u8; 5] = b"PARC3";
/// Encoding version written after [`PROFILE_MAGIC`] (v1 in commitment format v3).
pub const PROFILE_VERSION: u8 = 1;
/// Maximum number of algorithms carried by one [`ProtoArcProfile`].
pub const MAX_PROFILE_ALGORITHMS: usize = 8;
/// Literal domain-separation tag hashed before `alg_len || alg_ids` by
/// [`ProtoArcProfile::algorithm_set_digest`].
pub const TAG_PROFILE_ALGS: &[u8] = b"protoarc:v3:profile:algs";
/// Longest canonical byte encoding [`encode_profile_tail_into`] can produce:
/// `u8 redaction_mode` + 5 minimal LEB128 varints (`ibt`, `chunk_size`, `arity`,
/// `COLLECTION_THRESHOLD`, `COLLECTION_CHUNK_SIZE`).
pub const PROFILE_TAIL_MAX_LEN: usize = 1
    + 3 * 10
    + varint_len_u64(COLLECTION_THRESHOLD as u64)
    + varint_len_u64(COLLECTION_CHUNK_SIZE as u64);
/// Longest canonical byte encoding [`ProtoArcProfile::encode_into`] can produce.
pub const PROFILE_MAX_LEN: usize =
    PROFILE_MAGIC.len() + 1 + 1 + MAX_PROFILE_ALGORITHMS + PROFILE_TAIL_MAX_LEN;

/// Encode the shared canonical profile/descriptor tail (`mode | ibt | chunk_size | arity | 16 | 16`)
/// used by both `PARC3` ([`ProtoArcProfile`]) and `PATD` v2 (`TreeDesc`).
pub fn encode_profile_tail_into(
    mode: RedactionMode,
    chunk_config: ChunkTreeConfig,
    sink: &mut impl crate::view::ByteSink,
) -> Result<(), RuleError> {
    sink.write(&[mode.as_u8()])?;
    for v in [
        chunk_config.inline_bytes_threshold,
        chunk_config.chunk_size,
        chunk_config.arity,
        COLLECTION_THRESHOLD,
        COLLECTION_CHUNK_SIZE,
    ] {
        write_varint_u64(v as u64, sink)?;
    }
    Ok(())
}

/// Decode a prefix holding the shared canonical profile/descriptor tail
/// (`mode | ibt | chunk_size | arity | 16 | 16`), advancing `input` past the tail.
pub fn decode_profile_tail_prefix(
    input: &mut &[u8],
) -> Result<(RedactionMode, ChunkTreeConfig), RuleError> {
    let (&mode_byte, rest) = input.split_first().ok_or(RuleError::UnexpectedEof)?;
    let mut cur = rest;
    let mode = RedactionMode::from_u8(mode_byte)
        .ok_or(RuleError::InvalidProfile("unknown redaction mode"))?;
    let inline_bytes_threshold = read_varint_usize(&mut cur)?;
    let chunk_size = read_varint_usize(&mut cur)?;
    let arity = read_varint_usize(&mut cur)?;
    let list_threshold = read_varint_usize(&mut cur)?;
    let list_chunk_size = read_varint_usize(&mut cur)?;
    if list_threshold != COLLECTION_THRESHOLD || list_chunk_size != COLLECTION_CHUNK_SIZE {
        return Err(RuleError::InvalidProfile(
            "list collection threshold or chunk size is not format v3",
        ));
    }
    let chunk_config = ChunkTreeConfig::new(inline_bytes_threshold, chunk_size, arity)?;
    *input = cur;
    Ok((mode, chunk_config))
}

/// Decode and validate the shared canonical profile/descriptor tail, refusing trailing bytes.
pub fn decode_profile_tail(bytes: &[u8]) -> Result<(RedactionMode, ChunkTreeConfig), RuleError> {
    let mut cur = bytes;
    let decoded = decode_profile_tail_prefix(&mut cur)?;
    if !cur.is_empty() {
        return Err(RuleError::TrailingBytes);
    }
    Ok(decoded)
}

/// Schema-free commitment profile paired with bare v3 roots (`core/E5.F42`).
///
/// Canonical wire layout (`PARC3` v1):
/// ```text
/// profile := "PARC3" | u8 version (1) | u8 alg_len | alg_id[alg_len] (ascending, unique)
///          | u8 redaction_mode
///          | varint inline_bytes_threshold | varint chunk_size | varint arity
///          | varint list_threshold | varint list_chunk_size
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProtoArcProfile {
    algorithms: [AlgorithmId; MAX_PROFILE_ALGORITHMS],
    alg_len: u8,
    mode: RedactionMode,
    chunk_config: ChunkTreeConfig,
}

impl ProtoArcProfile {
    /// Construct and validate a [`ProtoArcProfile`].
    ///
    /// Sorts `algorithms` ascending by raw [`AlgorithmId`] byte, allowing at most
    /// [`MAX_PROFILE_ALGORITHMS`] (8) unique non-zero ids (including extension ids), and refusing
    /// empty slices, lengths exceeding [`MAX_PROFILE_ALGORITHMS`], duplicates, or invalid
    /// `chunk_config`.
    pub fn new(
        algorithms: &[AlgorithmId],
        mode: RedactionMode,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, RuleError> {
        chunk_config.validate()?;
        if algorithms.is_empty() {
            return Err(RuleError::InvalidProfile("algorithm set cannot be empty"));
        }
        if algorithms.len() > MAX_PROFILE_ALGORITHMS {
            return Err(RuleError::InvalidProfile("too many algorithms in profile"));
        }
        let mut sorted = [AlgorithmId::SHA256; MAX_PROFILE_ALGORITHMS];
        sorted[..algorithms.len()].copy_from_slice(algorithms);
        sorted[..algorithms.len()].sort_unstable_by_key(|a| a.as_u8());
        for pair in sorted[..algorithms.len()].windows(2) {
            if pair[0] == pair[1] {
                return Err(RuleError::InvalidProfile("duplicate algorithm in profile"));
            }
        }
        Ok(Self {
            algorithms: sorted,
            alg_len: algorithms.len() as u8,
            mode,
            chunk_config,
        })
    }

    /// Construct a single-algorithm SHA-256 profile.
    pub fn sha256(mode: RedactionMode, chunk_config: ChunkTreeConfig) -> Result<Self, RuleError> {
        Self::new(&[AlgorithmId::SHA256], mode, chunk_config)
    }

    /// Construct a dual-algorithm SHA-256 + BLAKE3 profile.
    pub fn sha256_blake3(
        mode: RedactionMode,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, RuleError> {
        Self::new(
            &[AlgorithmId::SHA256, AlgorithmId::BLAKE3],
            mode,
            chunk_config,
        )
    }

    /// Declared algorithms in canonical ascending [`AlgorithmId`] order.
    #[inline]
    pub fn algorithms(&self) -> &[AlgorithmId] {
        &self.algorithms[..self.alg_len as usize]
    }

    /// Returns `true` if `alg` is included in this profile's algorithm set.
    #[inline]
    pub fn contains_algorithm(&self, alg: AlgorithmId) -> bool {
        self.algorithms().contains(&alg)
    }

    /// Redaction mode fixed for trees under this profile.
    #[inline]
    pub const fn mode(&self) -> RedactionMode {
        self.mode
    }

    /// Chunk-tree configuration fixed for trees under this profile.
    #[inline]
    pub const fn chunk_config(&self) -> ChunkTreeConfig {
        self.chunk_config
    }

    /// Digest committing strictly to the canonical sorted algorithm set (`Q21`), invariant to
    /// redaction mode, chunk settings, caches, and reader options.
    pub fn algorithm_set_digest<H: RuleHasher<Digest = [u8; 32]>>(&self) -> TreeHash {
        let mut h = H::new();
        h.update(TAG_PROFILE_ALGS);
        let len_byte = [self.alg_len];
        h.update(&len_byte);
        let mut raw = [0u8; MAX_PROFILE_ALGORITHMS];
        let n = self.alg_len as usize;
        for (slot, alg) in raw[..n].iter_mut().zip(self.algorithms()) {
            *slot = alg.as_u8();
        }
        h.update(&raw[..n]);
        TreeHash::with_algorithm_id(H::ALGORITHM_ID, h.finalize())
    }

    /// Digest committing strictly to the canonical sorted algorithm set using a [`HasherAlg`].
    pub fn algorithm_set_digest_with(&self, alg: &dyn HasherAlg) -> TreeHash {
        let mut raw = [0u8; MAX_PROFILE_ALGORITHMS];
        let n = self.alg_len as usize;
        for (slot, id) in raw[..n].iter_mut().zip(self.algorithms()) {
            *slot = id.as_u8();
        }
        let len_byte = [self.alg_len];
        alg.hash_parts(&[TAG_PROFILE_ALGS, &len_byte, &raw[..n]])
    }

    /// Encode canonical profile bytes into `out`, returning the number of bytes written.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, RuleError> {
        let mut sink = SliceSink::new(out);
        use crate::view::ByteSink as _;
        sink.write(PROFILE_MAGIC)?;
        sink.write(&[PROFILE_VERSION, self.alg_len])?;
        for alg in self.algorithms() {
            sink.write(&[alg.as_u8()])?;
        }
        encode_profile_tail_into(self.mode, self.chunk_config, &mut sink)?;
        Ok(sink.written().len())
    }

    /// Allocate and return canonical profile bytes.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = [0u8; PROFILE_MAX_LEN];
        let len = self
            .encode_into(&mut buf)
            .expect("PROFILE_MAX_LEN fits any valid ProtoArcProfile");
        buf[..len].to_vec()
    }

    /// Decode a canonical `PARC3` prefix and return `(profile, remaining_bytes)`.
    ///
    /// Validates magic, version, algorithm count (`1..=8`), non-zero strictly ascending
    /// unique [`AlgorithmId`]s (extension non-zero ids are allowed), known [`RedactionMode`],
    /// minimal varints, [`ChunkTreeConfig`], and format-v3 list constants, leaving any trailing
    /// payload (such as encoded bare roots) in the returned remainder slice.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), RuleError> {
        let rest = if crate::sim::mutated(crate::sim::Canary::SkipProfileMagicCheck)
            && bytes.len() >= PROFILE_MAGIC.len()
        {
            &bytes[PROFILE_MAGIC.len()..]
        } else {
            bytes
                .strip_prefix(PROFILE_MAGIC.as_slice())
                .ok_or(RuleError::InvalidProfile("magic"))?
        };
        let (&version, rest) = rest.split_first().ok_or(RuleError::UnexpectedEof)?;
        if version != PROFILE_VERSION {
            return Err(RuleError::InvalidProfile("unsupported version"));
        }
        let (&count_byte, cur) = rest.split_first().ok_or(RuleError::UnexpectedEof)?;
        let count = usize::from(count_byte);
        if count == 0 || count > MAX_PROFILE_ALGORITHMS {
            return Err(RuleError::InvalidProfile("algorithm count"));
        }
        if cur.len() < count {
            return Err(RuleError::UnexpectedEof);
        }
        let (alg_bytes, mut tail) = cur.split_at(count);
        let mut algorithms = [AlgorithmId::SHA256; MAX_PROFILE_ALGORITHMS];
        let mut prev: u8 = 0;
        for (dst, &b) in algorithms[..count].iter_mut().zip(alg_bytes) {
            let alg = AlgorithmId::from_u8(b)?;
            if b <= prev && !crate::sim::mutated(crate::sim::Canary::SkipAlgorithmAscCheck) {
                return Err(RuleError::InvalidProfile(
                    "algorithms must be strictly ascending and unique",
                ));
            }
            prev = b;
            *dst = alg;
        }
        let (mode, chunk_config) = decode_profile_tail_prefix(&mut tail)?;
        Ok((
            Self {
                algorithms,
                alg_len: count_byte,
                mode,
                chunk_config,
            },
            tail,
        ))
    }

    /// Decode and strictly validate canonical profile bytes, refusing trailing bytes, zero
    /// `AlgorithmId`, unknown redaction modes, unsorted or duplicate algorithms, empty or `>8`
    /// algorithm counts, non-minimal varints, invalid chunk configs, and non-v3 list constants
    /// (extension non-zero `AlgorithmId`s are allowed).
    pub fn decode(bytes: &[u8]) -> Result<Self, RuleError> {
        let (profile, rest) = Self::decode_prefix(bytes)?;
        if !rest.is_empty() {
            return Err(RuleError::TrailingBytes);
        }
        Ok(profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hasher::{Blake3Alg, Blake3Hasher, Sha256Alg, Sha256Hasher};

    fn test_cfg() -> ChunkTreeConfig {
        ChunkTreeConfig::new(64, 4096, 4).unwrap()
    }

    #[test]
    fn no_alloc_profile_roundtrip_and_digest() {
        let ext = AlgorithmId::from_u8(200).unwrap();
        let profile = ProtoArcProfile::new(
            &[ext, AlgorithmId::SHA256],
            RedactionMode::PlainHash,
            test_cfg(),
        )
        .unwrap();
        let mut buf = [0u8; PROFILE_MAX_LEN];
        let len = profile.encode_into(&mut buf).unwrap();
        assert_eq!(ProtoArcProfile::decode(&buf[..len]).unwrap(), profile);

        let mut with_tail = [0u8; PROFILE_MAX_LEN + 2];
        with_tail[..len].copy_from_slice(&buf[..len]);
        with_tail[len] = 0xAA;
        with_tail[len + 1] = 0xBB;
        let (decoded, rest) = ProtoArcProfile::decode_prefix(&with_tail[..len + 2]).unwrap();
        assert_eq!(decoded, profile);
        assert_eq!(rest, &[0xAA, 0xBB]);
        assert_eq!(
            ProtoArcProfile::decode(&with_tail[..len + 2]),
            Err(RuleError::TrailingBytes)
        );
        assert_eq!(
            profile.algorithm_set_digest::<Sha256Hasher>(),
            profile.algorithm_set_digest_with(&Sha256Alg::new())
        );
        assert_eq!(
            profile.algorithm_set_digest::<Blake3Hasher>(),
            profile.algorithm_set_digest_with(&Blake3Alg::new())
        );
    }

    #[cfg(feature = "alloc")]
    fn to_hex(bytes: &[u8]) -> alloc::string::String {
        use core::fmt::Write as _;
        let mut out = alloc::string::String::with_capacity(bytes.len() * 2);
        for b in bytes {
            write!(&mut out, "{b:02x}").unwrap();
        }
        out
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn encode_decode_roundtrip_and_canonical_order() {
        let p_ab = ProtoArcProfile::new(
            &[AlgorithmId::BLAKE3, AlgorithmId::SHA256],
            RedactionMode::PlainHash,
            test_cfg(),
        )
        .unwrap();
        let p_ba = ProtoArcProfile::sha256_blake3(RedactionMode::PlainHash, test_cfg()).unwrap();
        assert_eq!(p_ab, p_ba);
        assert_eq!(
            p_ab.algorithms(),
            &[AlgorithmId::SHA256, AlgorithmId::BLAKE3]
        );
        let bytes = p_ab.encode();
        assert_eq!(ProtoArcProfile::decode(&bytes).unwrap(), p_ab);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn decode_refuses_malformed_profiles() {
        let p = ProtoArcProfile::sha256_blake3(RedactionMode::None, test_cfg()).unwrap();
        let valid = p.encode();

        // Trailing byte.
        let mut trailing = valid.clone();
        trailing.push(0x00);
        assert_eq!(
            ProtoArcProfile::decode(&trailing),
            Err(RuleError::TrailingBytes)
        );

        const M: usize = PROFILE_MAGIC.len();

        // Bad magic.
        let mut bad_magic = valid.clone();
        bad_magic[M - 1] = b'2';
        assert_eq!(
            ProtoArcProfile::decode(&bad_magic),
            Err(RuleError::InvalidProfile("magic"))
        );

        // Bad version.
        let mut bad_ver = valid.clone();
        bad_ver[M] = 2;
        assert_eq!(
            ProtoArcProfile::decode(&bad_ver),
            Err(RuleError::InvalidProfile("unsupported version"))
        );

        // Zero algorithm count.
        let zero_count = [b'P', b'A', b'R', b'C', b'3', 1, 0, 0, 64, 1, 4, 16, 16];
        assert_eq!(
            ProtoArcProfile::decode(&zero_count),
            Err(RuleError::InvalidProfile("algorithm count"))
        );

        // Unsorted algorithms on the wire: [2, 1].
        let mut unsorted = valid.clone();
        unsorted[M + 2] = 2;
        unsorted[M + 3] = 1;
        assert_eq!(
            ProtoArcProfile::decode(&unsorted),
            Err(RuleError::InvalidProfile(
                "algorithms must be strictly ascending and unique"
            ))
        );

        // Duplicate algorithms on the wire: [1, 1].
        let mut dup = valid.clone();
        dup[M + 2] = 1;
        dup[M + 3] = 1;
        assert_eq!(
            ProtoArcProfile::decode(&dup),
            Err(RuleError::InvalidProfile(
                "algorithms must be strictly ascending and unique"
            ))
        );

        // Zero AlgorithmId.
        let mut zero_alg = valid.clone();
        zero_alg[M + 2] = 0;
        assert_eq!(
            ProtoArcProfile::decode(&zero_alg),
            Err(RuleError::InvalidAlgorithmId(0))
        );

        // Unknown redaction mode.
        let mut bad_mode = valid.clone();
        bad_mode[M + 4] = 9;
        assert_eq!(
            ProtoArcProfile::decode(&bad_mode),
            Err(RuleError::InvalidProfile("unknown redaction mode"))
        );

        // Non-minimal varint (encode ibt = 64 as two bytes [0xC0, 0x00]).
        let mut non_minimal = valid[..M + 5].to_vec();
        non_minimal.extend_from_slice(&[0xC0, 0x00]);
        non_minimal.extend_from_slice(&valid[M + 6..]);
        assert_eq!(
            ProtoArcProfile::decode(&non_minimal),
            Err(RuleError::NonCanonicalVarint)
        );

        // Truncated varint (cuts off mid-varint of chunk_size = 4096 [0x80, 0x20]).
        assert_eq!(
            ProtoArcProfile::decode(&valid[..M + 7]),
            Err(RuleError::UnexpectedEof)
        );

        // Non-v3 list_threshold (byte at end - 1).
        let mut bad_list = valid.clone();
        let len = bad_list.len();
        bad_list[len - 2] = 8;
        assert_eq!(
            ProtoArcProfile::decode(&bad_list),
            Err(RuleError::InvalidProfile(
                "list collection threshold or chunk size is not format v3"
            ))
        );

        // Constructor refusals.
        assert!(matches!(
            ProtoArcProfile::new(&[], RedactionMode::None, test_cfg()),
            Err(RuleError::InvalidProfile(_))
        ));
        assert!(matches!(
            ProtoArcProfile::new(
                &[AlgorithmId::SHA256, AlgorithmId::SHA256],
                RedactionMode::None,
                test_cfg(),
            ),
            Err(RuleError::InvalidProfile(_))
        ));
        let too_many: alloc::vec::Vec<_> = (1u8..=9u8)
            .map(|i| AlgorithmId::from_u8(i).unwrap())
            .collect();
        assert!(matches!(
            ProtoArcProfile::new(&too_many, RedactionMode::None, test_cfg()),
            Err(RuleError::InvalidProfile(_))
        ));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn algorithm_set_digest_commits_only_to_algorithms_q21() {
        let p_none = ProtoArcProfile::sha256_blake3(RedactionMode::None, test_cfg()).unwrap();
        let p_ph_other_cfg = ProtoArcProfile::new(
            &[AlgorithmId::BLAKE3, AlgorithmId::SHA256],
            RedactionMode::PlainHash,
            ChunkTreeConfig::new(128, 1024, 2).unwrap(),
        )
        .unwrap();
        let p_sha_only = ProtoArcProfile::sha256(RedactionMode::None, test_cfg()).unwrap();

        let d1 = p_none.algorithm_set_digest::<Sha256Hasher>();
        let d2 = p_ph_other_cfg.algorithm_set_digest::<Sha256Hasher>();
        let d3 = p_sha_only.algorithm_set_digest::<Sha256Hasher>();
        assert_eq!(d1, d2);
        assert_eq!(d1, p_none.algorithm_set_digest_with(&Sha256Alg::new()));
        assert_ne!(d1, d3);

        // Also works under BLAKE3.
        assert_eq!(
            p_none.algorithm_set_digest::<Blake3Hasher>(),
            p_none.algorithm_set_digest_with(&Blake3Alg::new())
        );

        // Pinned vector check (SPEC.md §4.5):
        // config = ChunkTreeConfig(64, 4096, 4), mode = NONE, algs = [SHA256, BLAKE3]
        assert_eq!(to_hex(&p_none.encode()), "50415243330102010200408020041010");
        // Verified against runtime Sha256(TAG_PROFILE_ALGS || 0x02 || 0x01 || 0x02):
        let mut expected = Sha256Hasher::new();
        expected.update(b"protoarc:v3:profile:algs\x02\x01\x02");
        assert_eq!(d1, TreeHash::sha256(expected.finalize()));
    }
}
