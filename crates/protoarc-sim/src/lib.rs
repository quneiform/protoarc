//! Deterministic in-process simulator and guard-drop canary harness for `protoarc`.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use protoarc_rule::sim::{Canary, CanaryGuard};
use protoarc_rule::varint::read_varint_u64;
use protoarc_rule::{
    Blake3Alg, COLLECTION_THRESHOLD, ChunkTreeConfig, FieldKindTag, HasherAlg, LeafKind, NodeKind,
    PROFILE_MAGIC, ProtoArcProfile, RedactionMode, RuleError, Sha256Alg, TreeHash,
    decode_node_block, verify_stored_block_sha256,
};
use protoarc_tree::{
    AlgorithmId, BlockStore, ChunkReader, DecodeOptions, FieldDiff, FieldEdit, FieldPath,
    FieldValue, MapKey, PathStep, ProfiledRoots, ProtoArc, ProtoNode, ProtoTree, Scalar,
    StoreError, ValueView,
};

/// Deterministic SplitMix64 PRNG so any failure reproduces from `--seed N`.
#[derive(Clone, Debug)]
pub struct SimRng(u64);

impl SimRng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below((hi - lo + 1) as u64) as usize
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

/// In-memory `BlockStore` + snapshot `ChunkReader` with zero filesystem/OS interaction.
#[derive(Default)]
pub struct SimStore {
    blocks: RwLock<BTreeMap<TreeHash, Arc<[u8]>>>,
}

impl SimStore {
    pub fn snapshot(&self) -> SimReader {
        SimReader {
            blocks: self.blocks.read().unwrap().clone(),
        }
    }

    pub fn sha256_blocks(&self) -> BTreeMap<TreeHash, Vec<u8>> {
        self.blocks
            .read()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.algorithm_id() == AlgorithmId::SHA256)
            .map(|(&k, v)| (k, v.to_vec()))
            .collect()
    }

    pub fn corrupt_one_bit(&self, hash: &TreeHash) -> Option<Vec<u8>> {
        let guard = self.blocks.read().unwrap();
        let orig = guard.get(hash)?;
        let mut bad = orig.to_vec();
        if let Some(last) = bad.last_mut() {
            *last ^= 0x01;
        }
        Some(bad)
    }
}

impl BlockStore for SimStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        Ok(self.blocks.read().unwrap().get(hash).cloned())
    }

    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        self.blocks.write().unwrap().insert(hash, bytes);
        Ok(())
    }
}

pub struct SimReader {
    blocks: BTreeMap<TreeHash, Arc<[u8]>>,
}

impl ChunkReader for SimReader {
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
        self.blocks.get(hash).map(|b| &**b)
    }
}

fn sim_chunk_config() -> ChunkTreeConfig {
    ChunkTreeConfig::new(16, 16, 4).expect("valid sim chunk config")
}

fn make_arc(
    mode: RedactionMode,
    cfg: ChunkTreeConfig,
    fields: BTreeMap<u32, FieldValue>,
) -> ProtoArc {
    let node = ProtoNode::with_chunk_config(NodeKind::Message, mode, fields, Vec::new(), cfg)
        .expect("valid node");
    ProtoArc::from_node(Arc::new(node))
}

fn gen_scalar(rng: &mut SimRng) -> Scalar {
    match rng.below(6) {
        0 => Scalar::Int32(rng.next_u64() as i32),
        1 => Scalar::Int64(rng.next_u64() as i64),
        2 => Scalar::Uint64(rng.next_u64()),
        3 => Scalar::Bool(rng.below(2) == 0),
        4 => {
            let bits = *rng.pick(&[
                0.0_f64.to_bits(),
                (-0.0_f64).to_bits(),
                0x7ff8_0000_0000_0001_u64,
                0x7ff8_0000_0000_0002_u64,
            ]);
            Scalar::Double(f64::from_bits(bits))
        }
        _ => Scalar::Enum(rng.below(12) as i32),
    }
}

fn scalars_bit_equal(a: &Scalar, b: &Scalar) -> bool {
    match (a, b) {
        (Scalar::Float(x), Scalar::Float(y)) => x.to_bits() == y.to_bits(),
        (Scalar::Double(x), Scalar::Double(y)) => x.to_bits() == y.to_bits(),
        _ => a == b,
    }
}

fn field_values_bit_equal(a: Option<&FieldValue>, b: Option<&FieldValue>) -> bool {
    match (a, b) {
        (Some(FieldValue::Scalar(x)), Some(FieldValue::Scalar(y))) => scalars_bit_equal(x, y),
        (Some(x), Some(y)) => x == y,
        (None, None) => true,
        _ => false,
    }
}

fn gen_bytes(rng: &mut SimRng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.next_u64() as u8).collect()
}

fn gen_string(rng: &mut SimRng, len: usize) -> String {
    (0..len)
        .map(|_| (b'a' + rng.below(26) as u8) as char)
        .collect()
}

fn gen_fields(
    rng: &mut SimRng,
    mode: RedactionMode,
    cfg: ChunkTreeConfig,
) -> BTreeMap<u32, FieldValue> {
    let mut f = BTreeMap::new();
    // Field 1: scalar (including exact +/-0.0 and distinct NaN payloads)
    f.insert(1, FieldValue::Scalar(gen_scalar(rng)));
    // Field 2: string spanning inline (<=16) and chunked (>16) boundaries
    let str_len = *rng.pick(&[0usize, 5, 16, 17, 35]);
    f.insert(2, FieldValue::string(gen_string(rng, str_len)));
    // Field 3: bytes spanning chunk boundaries
    let bytes_len = *rng.pick(&[0usize, 15, 16, 17, 48]);
    f.insert(3, FieldValue::bytes(gen_bytes(rng, bytes_len)));
    // Field 4: nested message
    let mut child = BTreeMap::new();
    child.insert(1, FieldValue::Scalar(gen_scalar(rng)));
    let child_len = rng.range(1, 20);
    child.insert(2, FieldValue::string(gen_string(rng, child_len)));
    let child_node =
        ProtoNode::with_chunk_config(NodeKind::Message, mode, child, Vec::new(), cfg).unwrap();
    f.insert(
        4,
        FieldValue::Message(protoarc_tree::NodeRef::hot(child_node)),
    );
    // Field 5: repeated list right across inline <-> collection boundary (16)
    let list_len = *rng.pick(&[
        0usize,
        1,
        15,
        COLLECTION_THRESHOLD,
        COLLECTION_THRESHOLD + 1,
        33,
    ]);
    let list = (0..list_len)
        .map(|_| FieldValue::Scalar(Scalar::Int32(rng.next_u64() as i32)))
        .collect();
    f.insert(5, FieldValue::repeated(list));
    // Field 6: ordered map
    let mut map = BTreeMap::new();
    let map_n = rng.range(1, 5);
    for idx in 0..map_n {
        map.insert(
            MapKey::from(format!("k{idx}")),
            FieldValue::Scalar(Scalar::Uint64(rng.next_u64())),
        );
    }
    f.insert(6, FieldValue::map(map));
    f
}

/// Execute all deterministic simulation & invariant checks for one `seed`.
pub fn run_seed(seed: u64) -> Result<(), String> {
    let mut rng = SimRng::new(seed);
    let cfg = sim_chunk_config();
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let mode = if rng.below(2) == 0 {
        RedactionMode::None
    } else {
        RedactionMode::PlainHash
    };

    // 1. Fork equivalence: incremental fork matches a fresh full tree build.
    let mut base_fields = gen_fields(&mut rng, mode, cfg);
    let base_arc = make_arc(mode, cfg, base_fields.clone());
    let new_f1 = FieldValue::Scalar(gen_scalar(&mut rng));
    let fork_len = rng.range(1, 32);
    let new_f2 = FieldValue::string(gen_string(&mut rng, fork_len));
    let diff = FieldDiff::new(vec![
        FieldEdit::set(FieldPath::fields(&[1]), new_f1.clone()),
        FieldEdit::set(FieldPath::fields(&[2]), new_f2.clone()),
    ]);
    let forked_arc = base_arc
        .fork(&diff)
        .map_err(|e| format!("seed {seed}: fork failed: {e}"))?;
    base_fields.insert(1, new_f1);
    base_fields.insert(2, new_f2);
    let rebuilt_arc = make_arc(mode, cfg, base_fields.clone());
    if forked_arc.root_hash(&sha) != rebuilt_arc.root_hash(&sha)
        || forked_arc.root_hash(&blake) != rebuilt_arc.root_hash(&blake)
    {
        return Err(format!(
            "seed {seed}: fork hash mismatch against fresh build"
        ));
    }

    // 2. Q20/Q21 & Cold view + StoreBacked parity + BlockDigest verification (Canary #4).
    let p_sha = ProtoArcProfile::sha256(mode, cfg).map_err(|e| e.to_string())?;
    let p_both = ProtoArcProfile::sha256_blake3(mode, cfg).map_err(|e| e.to_string())?;

    let store_sha = SimStore::default();
    let store_both = Arc::new(SimStore::default());
    let roots_sha = ProfiledRoots::dehydrate_into(&forked_arc, p_sha, &store_sha)
        .map_err(|e| format!("seed {seed}: dehydrate sha: {e}"))?;
    let roots_both = ProfiledRoots::dehydrate_into(&forked_arc, p_both, &*store_both)
        .map_err(|e| format!("seed {seed}: dehydrate both: {e}"))?;

    if roots_sha.root_for(AlgorithmId::SHA256) != roots_both.root_for(AlgorithmId::SHA256) {
        return Err(format!(
            "seed {seed}: Q20 bare SHA-256 root drifted with BLAKE3"
        ));
    }
    if store_sha.sha256_blocks() != store_both.sha256_blocks() {
        return Err(format!(
            "seed {seed}: Q20 SHA-256 stored blocks drifted with BLAKE3"
        ));
    }

    let p_alt = ProtoArcProfile::new(
        &[AlgorithmId::BLAKE3, AlgorithmId::SHA256],
        if mode == RedactionMode::None {
            RedactionMode::PlainHash
        } else {
            RedactionMode::None
        },
        ChunkTreeConfig::new(64, 1024, 2).unwrap(),
    )
    .unwrap();
    if p_both.algorithm_set_digest::<Sha256HasherAlias>()
        != p_alt.algorithm_set_digest::<Sha256HasherAlias>()
    {
        return Err(format!(
            "seed {seed}: Q21 algorithm_set_digest changed with mode/cfg"
        ));
    }

    // ProfiledRoots encode/decode roundtrip + PARC3 magic & ascending checks.
    let encoded_roots = roots_both.encode();
    let decoded_roots = ProfiledRoots::decode(&encoded_roots)
        .map_err(|e| format!("seed {seed}: ProfiledRoots decode: {e}"))?;
    if decoded_roots != roots_both {
        return Err(format!("seed {seed}: ProfiledRoots roundtrip mismatch"));
    }

    // Canary #2: SkipProfileMagicCheck
    let mut bad_magic = p_both.encode();
    bad_magic[0] ^= 0xFF;
    if ProtoArcProfile::decode(&bad_magic).is_ok() {
        return Err(format!("seed {seed}: bad PARC3 magic was accepted"));
    }

    // Canary #3: SkipAlgorithmAscCheck
    let mut unsorted = p_both.encode();
    let m_len = PROFILE_MAGIC.len();
    unsorted.swap(m_len + 2, m_len + 3);
    if ProtoArcProfile::decode(&unsorted).is_ok() {
        return Err(format!(
            "seed {seed}: unsorted PARC3 algorithms were accepted"
        ));
    }

    // ColdView + StoreBacked read parity against hot ProtoArc.
    let reader = store_both.snapshot();
    let mut cold = roots_both
        .open_cold_view(&reader, AlgorithmId::SHA256)
        .map_err(|e| format!("seed {seed}: open_cold_view: {e}"))?;
    let backed = roots_both
        .open_store_backed(
            Arc::clone(&store_both),
            AlgorithmId::BLAKE3,
            DecodeOptions::untrusted(),
        )
        .map_err(|e| format!("seed {seed}: open_store_backed: {e}"))?;

    // Field 4.1 traverses a dehydrated ColdRef child message and reads its scalar.
    let cold_scalar = cold
        .get(&FieldPath::fields(&[4, 1]))
        .map_err(|e| e.to_string())?;
    let hot_scalar = forked_arc
        .get(&FieldPath::fields(&[4, 1]))
        .map_err(|e| e.to_string())?;
    if !field_values_bit_equal(cold_scalar.as_ref(), hot_scalar) {
        return Err(format!("seed {seed}: ColdView field 4.1 mismatch"));
    }
    match backed
        .get(&FieldPath::fields(&[4, 1]))
        .map_err(|e| e.to_string())?
    {
        Some(ValueView::Scalar(got)) => {
            if !matches!(hot_scalar, Some(FieldValue::Scalar(exp)) if scalars_bit_equal(&got, exp))
            {
                return Err(format!("seed {seed}: StoreBacked field 4.1 mismatch"));
            }
        }
        other => return Err(format!("seed {seed}: unexpected backed view: {other:?}")),
    }

    // Canary #4: SkipRootBlockDigestVerify
    let sha_root = roots_both.root_for(AlgorithmId::SHA256).unwrap();
    let corrupted = store_both
        .corrupt_one_bit(&sha_root)
        .ok_or_else(|| format!("seed {seed}: missing sha root block in store"))?;
    if verify_stored_block_sha256(*sha_root.as_bytes(), &corrupted, mode).is_ok() {
        return Err(format!(
            "seed {seed}: 1-bit corrupted root block verified ok"
        ));
    }

    // 3. Canonical wire refusals: Canary #1 (SkipCanonicalFieldOrder) & #5 (AllowNonMinimalVarint).
    let mut non_minimal: &[u8] = &[0x81, 0x00];
    if read_varint_u64(&mut non_minimal).is_ok() {
        return Err(format!(
            "seed {seed}: non-minimal varint [0x81, 0x00] was accepted"
        ));
    }

    // Hand-craft a descending-field node block (field 2 followed by field 1).
    let magic = if mode == RedactionMode::None {
        b"PA3M"
    } else {
        b"PH3M"
    };
    let descending_block = [
        magic[0],
        magic[1],
        magic[2],
        magic[3],
        2, // field_count = 2
        2,
        FieldKindTag::Bool as u8,
        1, // field 2: bool true
        1,
        FieldKindTag::Bool as u8,
        0, // field 1: bool false (out of order!)
        0, // unknown_count = 0
    ];
    match decode_node_block(&descending_block, None) {
        Err(RuleError::NonAscendingFieldNumber { .. }) => {}
        other => {
            return Err(format!(
                "seed {seed}: expected NonAscendingFieldNumber, got {other:?}"
            ));
        }
    }

    // 4. Collection length commitment: Canary #8 (SkipCollectionLengthCommit).
    let inner = TreeHash::sha256([seed as u8; 32]);
    let root_17 = sha
        .hash_list_root(mode, LeafKind::Values, 17, inner)
        .map_err(|e| e.to_string())?;
    let root_18 = sha
        .hash_list_root(mode, LeafKind::Values, 18, inner)
        .map_err(|e| e.to_string())?;
    if root_17 == root_18 {
        return Err(format!("seed {seed}: list roots of len 17 and 18 collided"));
    }

    // 5. PLAIN_HASH stub soundness & NONE stub refusal: Canaries #6 and #7.
    let mut ph_fields = gen_fields(&mut rng, RedactionMode::PlainHash, cfg);
    let secret = b"SECRET-VAL-01234";
    ph_fields.insert(2, FieldValue::string(String::from_utf8_lossy(secret)));
    let ph_arc = make_arc(RedactionMode::PlainHash, cfg, ph_fields);
    let stubbed = ph_arc
        .stub(&FieldPath::fields(&[2]), &[&sha, &blake])
        .map_err(|e| format!("seed {seed}: stub field 2: {e}"))?;
    if stubbed.root_hash(&sha) != ph_arc.root_hash(&sha) {
        return Err(format!(
            "seed {seed}: PLAIN_HASH stub altered SHA-256 root hash"
        ));
    }

    let ph_block = protoarc_tree::encode_node_block_with(&sha, stubbed.root())
        .map_err(|e| format!("seed {seed}: encode stubbed block: {e}"))?;
    if ph_block.windows(secret.len()).any(|w| w == secret) {
        return Err(format!(
            "seed {seed}: secret leaked into stubbed node block"
        ));
    }

    let mut stub_in_none = ph_block;
    stub_in_none[..4].copy_from_slice(b"PA3M");
    if decode_node_block(&stub_in_none, None).is_ok() {
        return Err(format!(
            "seed {seed}: stub was accepted under RedactionMode::None"
        ));
    }

    Ok(())
}

type Sha256HasherAlias = protoarc_rule::Sha256Hasher;

/// Run `count` consecutive seeds starting at `start`.
pub fn run_seeds(start: u64, count: u64) -> Result<(), (u64, String)> {
    for seed in start..start.saturating_add(count) {
        if let Err(msg) = run_seed(seed) {
            return Err((seed, msg));
        }
    }
    Ok(())
}

fn expected_canary_failure(canary: Canary) -> &'static str {
    match canary {
        Canary::None => "",
        Canary::SkipCanonicalFieldOrder => "expected NonAscendingFieldNumber",
        Canary::SkipProfileMagicCheck => "bad PARC3 magic was accepted",
        Canary::SkipAlgorithmAscCheck => "unsorted PARC3 algorithms were accepted",
        Canary::SkipRootBlockDigestVerify => "1-bit corrupted root block verified ok",
        Canary::AllowNonMinimalVarint => "non-minimal varint [0x81, 0x00] was accepted",
        Canary::AllowStubUnderNone => "stub was accepted under RedactionMode::None",
        Canary::SkipStubKindTag => "PLAIN_HASH stub altered SHA-256 root hash",
        Canary::SkipCollectionLengthCommit => "list roots of len 17 and 18 collided",
    }
}

/// Run all 8 guard-drop canaries across every seed in `start..start + count` and fail if any
/// disabled guard passes on any seed or fails for an unexpected reason.
pub fn run_all_canaries(start: u64, count: u64) -> Result<(), String> {
    for &canary in Canary::ALL {
        let _guard = CanaryGuard::arm(canary);
        let expected = expected_canary_failure(canary);
        for seed in start..start.saturating_add(count) {
            match run_seed(seed) {
                Ok(()) => {
                    return Err(format!(
                        "canary `{}` unexpectedly passed on seed {seed}",
                        canary.name()
                    ));
                }
                Err(msg) if !msg.contains(expected) => {
                    return Err(format!(
                        "canary `{}` failed on seed {seed} with unexpected error (expected `{expected}`): {msg}",
                        canary.name()
                    ));
                }
                Err(_) => {}
            }
        }
    }
    Ok(())
}

/// Helper for heap-flatness test: performs one complete cold-view open + read + verify pass.
pub fn cold_open_and_verify_once(seed: u64) -> Result<(), String> {
    let mut rng = SimRng::new(seed);
    let cfg = sim_chunk_config();
    let mode = RedactionMode::PlainHash;
    let fields = gen_fields(&mut rng, mode, cfg);
    let arc = make_arc(mode, cfg, fields);
    let profile = ProtoArcProfile::sha256_blake3(mode, cfg).unwrap();
    let store = Arc::new(SimStore::default());
    let roots = ProfiledRoots::dehydrate_into(&arc, profile, &*store).unwrap();
    let reader = store.snapshot();
    let mut cold = roots.open_cold_view(&reader, AlgorithmId::SHA256).unwrap();
    let _ = cold.get(&FieldPath::fields(&[2])).unwrap();
    let _ = cold
        .get(&FieldPath::new(vec![PathStep::index(5, 0)]))
        .unwrap();
    let sha_root = roots.root_for(AlgorithmId::SHA256).unwrap();
    let root_bytes = store.get(&sha_root).unwrap().unwrap();
    verify_stored_block_sha256(*sha_root.as_bytes(), &root_bytes, mode).unwrap();
    Ok(())
}
