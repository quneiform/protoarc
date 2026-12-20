// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic in-process simulator and guard-drop canary harness for `protoarc`.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use protoarc_rule::sim::{Canary, CanaryGuard};
use protoarc_rule::varint::read_varint_u64;
use protoarc_rule::{
    Blake3Alg, COLLECTION_THRESHOLD, ChunkTreeConfig, FieldKindTag, HasherAlg, LeafKind, NodeKind,
    PROFILE_MAGIC, ProtoArcProfile, RedactionMode, RuleError, Sha256Alg, TreeHash,
    decode_node_block, verify_and_update_batch_sha256, verify_and_update_keyed_map_sha256,
    verify_and_update_root_sha256, verify_collection_proof, verify_keyed_map_absence,
    verify_keyed_map_inclusion, verify_map_field_absence, verify_proof, verify_stored_block_sha256,
};
use protoarc_tree::{
    AlgorithmId, BlockStore, CachedBlockStore, ChunkReader, DecodeOptions, EditOp, FieldDiff,
    FieldEdit, FieldKind, FieldKindTable, FieldPath, FieldValue, MapKey, Mask, MerkleCollection,
    MerkleMap, NodeCache, NodeRef, PathStep, ProfiledRoots, ProtoArc, ProtoDraft, ProtoNode,
    ProtoTree, RecordingObserver, Scalar, ScalarKind, StoreBackedTree, StoreError, ValueKind,
    ValueView,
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

fn scalar_kind(s: &Scalar) -> ScalarKind {
    match s {
        Scalar::Bool(_) => ScalarKind::Bool,
        Scalar::Int32(_) => ScalarKind::Int32,
        Scalar::Int64(_) => ScalarKind::Int64,
        Scalar::Uint32(_) => ScalarKind::Uint32,
        Scalar::Uint64(_) => ScalarKind::Uint64,
        Scalar::Float(_) => ScalarKind::Float,
        Scalar::Double(_) => ScalarKind::Double,
        Scalar::Enum(_) | _ => ScalarKind::Enum,
    }
}

fn gen_leaf_msg(rng: &mut SimRng, mode: RedactionMode, cfg: ChunkTreeConfig) -> ProtoNode {
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(gen_scalar(rng)));
    let str_len = rng.range(1, 20);
    fields.insert(2, FieldValue::string(gen_string(rng, str_len)));
    let bytes_len = *rng.pick(&[0usize, 8, 24]);
    fields.insert(3, FieldValue::bytes(gen_bytes(rng, bytes_len)));
    ProtoNode::with_chunk_config(NodeKind::Message, mode, fields, Vec::new(), cfg).unwrap()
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
    // Field 4: depth-1 child message containing depth-2 grandchild message at field 3
    let grandchild = gen_leaf_msg(rng, mode, cfg);
    let mut child = BTreeMap::new();
    child.insert(1, FieldValue::Scalar(gen_scalar(rng)));
    let child_len = rng.range(1, 20);
    child.insert(2, FieldValue::string(gen_string(rng, child_len)));
    child.insert(3, FieldValue::Message(NodeRef::hot(grandchild)));
    let child_node =
        ProtoNode::with_chunk_config(NodeKind::Message, mode, child, Vec::new(), cfg).unwrap();
    f.insert(4, FieldValue::Message(NodeRef::hot(child_node)));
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
    // Field 6: ordered map of scalars
    let mut map = BTreeMap::new();
    let map_n = rng.range(1, 5);
    for idx in 0..map_n {
        map.insert(
            MapKey::from(format!("k{idx}")),
            FieldValue::Scalar(Scalar::Uint64(rng.next_u64())),
        );
    }
    f.insert(6, FieldValue::map(map));
    // Field 7: repeated nested messages (crossing COLLECTION_THRESHOLD to test LeafKind::Messages)
    let msg_list_len = *rng.pick(&[0usize, 2, COLLECTION_THRESHOLD + 1]);
    let msg_list = (0..msg_list_len)
        .map(|_| FieldValue::Message(NodeRef::hot(gen_leaf_msg(rng, mode, cfg))))
        .collect();
    f.insert(7, FieldValue::repeated(msg_list));
    // Field 8: map<string, Message>
    let mut msg_map = BTreeMap::new();
    let msg_map_n = rng.range(1, 3);
    for idx in 0..msg_map_n {
        msg_map.insert(
            MapKey::from(format!("m{idx}")),
            FieldValue::Message(NodeRef::hot(gen_leaf_msg(rng, mode, cfg))),
        );
    }
    f.insert(8, FieldValue::map(msg_map));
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

    // 1. Fork equivalence (including depth-2 nested edit): incremental fork matches fresh build.
    let mut base_fields = gen_fields(&mut rng, mode, cfg);
    let base_arc = make_arc(mode, cfg, base_fields.clone());
    let new_f1 = FieldValue::Scalar(gen_scalar(&mut rng));
    let fork_len = rng.range(1, 32);
    let new_f2 = FieldValue::string(gen_string(&mut rng, fork_len));
    let new_f431 = FieldValue::Scalar(gen_scalar(&mut rng));
    let diff = FieldDiff::new(vec![
        FieldEdit::set(FieldPath::fields(&[1]), new_f1.clone()),
        FieldEdit::set(FieldPath::fields(&[2]), new_f2.clone()),
        FieldEdit::set(FieldPath::fields(&[4, 3, 1]), new_f431.clone()),
    ]);
    let forked_arc = base_arc
        .fork(&diff)
        .map_err(|e| format!("seed {seed}: fork failed: {e}"))?;
    base_fields.insert(1, new_f1);
    base_fields.insert(2, new_f2);
    if let Some(FieldValue::Message(child_ref)) = base_fields.get(&4).cloned() {
        let mut child_fields = child_ref.as_hot().expect("hot child").fields().clone();
        if let Some(FieldValue::Message(gc_ref)) = child_fields.get(&3).cloned() {
            let mut gc_fields = gc_ref.as_hot().expect("hot grandchild").fields().clone();
            gc_fields.insert(1, new_f431);
            let new_gc =
                ProtoNode::with_chunk_config(NodeKind::Message, mode, gc_fields, Vec::new(), cfg)
                    .unwrap();
            child_fields.insert(3, FieldValue::Message(NodeRef::hot(new_gc)));
        }
        let new_child =
            ProtoNode::with_chunk_config(NodeKind::Message, mode, child_fields, Vec::new(), cfg)
                .unwrap();
        base_fields.insert(4, FieldValue::Message(NodeRef::hot(new_child)));
    }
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

    // Field 4.3.1 traverses two dehydrated ColdRef message hops and reads grandchild scalar.
    for check_path in [FieldPath::fields(&[4, 1]), FieldPath::fields(&[4, 3, 1])] {
        let cold_scalar = cold.get(&check_path).map_err(|e| e.to_string())?;
        let hot_scalar = forked_arc.get(&check_path).map_err(|e| e.to_string())?;
        if !field_values_bit_equal(cold_scalar.as_ref(), hot_scalar) {
            return Err(format!("seed {seed}: ColdView {check_path:?} mismatch"));
        }
        match backed.get(&check_path).map_err(|e| e.to_string())? {
            Some(ValueView::Scalar(got)) => {
                if !matches!(hot_scalar, Some(FieldValue::Scalar(exp)) if scalars_bit_equal(&got, exp))
                {
                    return Err(format!("seed {seed}: StoreBacked {check_path:?} mismatch"));
                }
            }
            other => return Err(format!("seed {seed}: unexpected backed view: {other:?}")),
        }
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

    // 5b. Deterministic cache sharding & NodeCache isolation: Canaries #9, #10, and #11.
    let run_cache_workload = || -> Result<protoarc_tree::CacheStats, String> {
        let backing = Arc::new(SimStore::default());
        let cached = protoarc_tree::CachedBlockStore::with_shards(backing, 160, 4);
        for i in 0u8..16 {
            let mut digest = [0u8; 32];
            digest[0] = i.wrapping_add(seed as u8);
            digest[1] = i.wrapping_mul(37);
            let h = TreeHash::sha256(digest);
            let payload: Arc<[u8]> = Arc::from(vec![i; 24].into_boxed_slice());
            cached
                .put(h, payload)
                .map_err(|e| format!("seed {seed}: cache put: {e}"))?;
        }
        for i in 0u8..16 {
            let mut digest = [0u8; 32];
            digest[0] = i.wrapping_add(seed as u8);
            digest[1] = i.wrapping_mul(37);
            let _ = cached
                .get(&TreeHash::sha256(digest))
                .map_err(|e| format!("seed {seed}: cache get: {e}"))?;
        }
        Ok(cached.stats())
    };
    let stats_a = run_cache_workload()?;
    let stats_b = run_cache_workload()?;
    if stats_a != stats_b {
        return Err(format!(
            "seed {seed}: ShardedLru cache stats diverged across identical runs: {stats_a:?} vs {stats_b:?}"
        ));
    }

    let node_cache = protoarc_tree::NodeCache::new(64 * 1024);
    let sample_hash = TreeHash::sha256([seed as u8; 32]);
    let unverified_node = Arc::new(ProtoNode::empty(RedactionMode::None));
    node_cache.insert(
        sample_hash,
        cfg,
        RedactionMode::None,
        Arc::clone(&unverified_node),
        64,
        false,
    );
    if node_cache
        .get(sample_hash, cfg, RedactionMode::None, true)
        .is_some()
    {
        return Err(format!(
            "seed {seed}: unverified NodeCache entry was returned to require_verified caller"
        ));
    }
    if node_cache
        .get(sample_hash, cfg, RedactionMode::PlainHash, false)
        .is_some()
    {
        return Err(format!(
            "seed {seed}: NodeCache leaked RedactionMode::None entry to PlainHash caller"
        ));
    }

    // 6. Deep multi-subsystem exercise (after all 11 canary checks so no canary is shadowed).
    exercise_subsystems(
        seed,
        &mut rng,
        mode,
        cfg,
        &sha,
        &blake,
        &base_arc,
        &forked_arc,
        &ph_arc,
        &roots_both,
        &store_both,
    )?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn exercise_subsystems(
    seed: u64,
    rng: &mut SimRng,
    mode: RedactionMode,
    cfg: ChunkTreeConfig,
    sha: &Sha256Alg,
    blake: &Blake3Alg,
    base_arc: &ProtoArc,
    forked_arc: &ProtoArc,
    ph_arc: &ProtoArc,
    roots_both: &ProfiledRoots,
    store_both: &Arc<SimStore>,
) -> Result<(), String> {
    // 6a. Nested stub + chunk stub in PLAIN_HASH mode.
    let nested_stubbed = ph_arc
        .stub(&FieldPath::fields(&[4, 2]), &[sha, blake])
        .map_err(|e| format!("seed {seed}: nested stub [4, 2]: {e}"))?;
    if nested_stubbed.root_hash(sha) != ph_arc.root_hash(sha)
        || nested_stubbed.root_hash(blake) != ph_arc.root_hash(blake)
    {
        return Err(format!("seed {seed}: nested stub altered root hash"));
    }
    if let Some(FieldValue::Repeated(items)) = ph_arc.root().get_field(5)
        && items.len() > COLLECTION_THRESHOLD
    {
        let chunk_stubbed = ph_arc
            .stub_chunk(&FieldPath::fields(&[5]), 0, &[sha, blake])
            .map_err(|e| format!("seed {seed}: stub_chunk: {e}"))?;
        if chunk_stubbed.root_hash(sha) != ph_arc.root_hash(sha)
            || chunk_stubbed.root_hash(blake) != ph_arc.root_hash(blake)
        {
            return Err(format!("seed {seed}: chunk stub altered root hash"));
        }
    }

    // 6b. Cold hydration via ProtoArc::hydrate_path + CachedBlockStore + NodeCache + RecordingObserver.
    let cached_store = Arc::new(CachedBlockStore::new(Arc::clone(store_both), 64 * 1024));
    let node_cache = Arc::new(NodeCache::new(64 * 1024));
    let sha_root = roots_both.root_for(AlgorithmId::SHA256).unwrap();
    let opts = DecodeOptions::untrusted();
    let cold_arc =
        ProtoArc::from_cold_with_alg_and_config(sha_root, sha, &*cached_store, &opts, cfg, mode)
            .map_err(|e| format!("seed {seed}: from_cold: {e}"))?;

    let p431 = FieldPath::fields(&[4, 3, 1]);
    let hyd_nested = cold_arc
        .hydrate_path_with_alg_and_config(&p431, sha, &*cached_store, &opts, cfg)
        .map_err(|e| format!("seed {seed}: hydrate 4.3.1: {e}"))?;
    if !field_values_bit_equal(
        hyd_nested.get(&p431).map_err(|e| e.to_string())?,
        forked_arc.get(&p431).map_err(|e| e.to_string())?,
    ) {
        return Err(format!("seed {seed}: hydrate_path 4.3.1 mismatch"));
    }
    if let Some(FieldValue::Repeated(items)) = forked_arc.root().get_field(5)
        && !items.is_empty()
    {
        let p50 = FieldPath::new(vec![PathStep::index(5, 0)]);
        let hyd_list = cold_arc
            .hydrate_path_with_alg_and_config(&p50, sha, &*cached_store, &opts, cfg)
            .map_err(|e| format!("seed {seed}: hydrate 5[0]: {e}"))?;
        if hyd_list.get(&p50).map_err(|e| e.to_string())?
            != forked_arc.get(&p50).map_err(|e| e.to_string())?
        {
            return Err(format!("seed {seed}: hydrate_path 5[0] mismatch"));
        }
    }
    if let Some(FieldValue::Repeated(items)) = forked_arc.root().get_field(7)
        && !items.is_empty()
    {
        let p701 = FieldPath::new(vec![PathStep::index(7, 0), PathStep::field(1)]);
        let hyd_msg_list = cold_arc
            .hydrate_path_with_alg_and_config(&p701, sha, &*cached_store, &opts, cfg)
            .map_err(|e| format!("seed {seed}: hydrate 7[0].1: {e}"))?;
        if !field_values_bit_equal(
            hyd_msg_list.get(&p701).map_err(|e| e.to_string())?,
            forked_arc.get(&p701).map_err(|e| e.to_string())?,
        ) {
            return Err(format!("seed {seed}: hydrate_path 7[0].1 mismatch"));
        }
    }

    let obs = RecordingObserver::new();
    let backed_cached = StoreBackedTree::new(sha_root, Arc::clone(&cached_store), opts, cfg, mode)
        .with_node_cache(Arc::clone(&node_cache));
    let m0_1 = FieldPath::new(vec![
        PathStep::key(8, MapKey::from("m0")),
        PathStep::field(1),
    ]);
    let _ = backed_cached
        .get_observed(&p431, &obs)
        .map_err(|e| format!("seed {seed}: get_observed: {e}"))?;
    let many = backed_cached
        .get_many_observed(&[FieldPath::fields(&[1]), m0_1.clone()], &obs)
        .map_err(|e| format!("seed {seed}: get_many_observed: {e}"))?;
    if many.len() != 2 || many[0].is_none() || many[1].is_none() {
        return Err(format!("seed {seed}: get_many_observed returned None"));
    }
    let forked_remote = backed_cached
        .fork_observed(
            &FieldDiff::new(vec![FieldEdit::set(
                FieldPath::fields(&[1]),
                FieldValue::Scalar(gen_scalar(rng)),
            )]),
            &obs,
        )
        .map_err(|e| format!("seed {seed}: fork_observed: {e}"))?;
    if forked_remote.root() == sha_root && forked_arc.get(&FieldPath::fields(&[1])).is_ok() {
        // hash collision or identical scalar is fine, just check snapshot counters advanced
    }
    let snap = obs.snapshot();
    if snap.gets < 3 || snap.forks < 1 {
        return Err(format!(
            "seed {seed}: expected observer counters >= (3,1), got ({},{})",
            snap.gets, snap.forks
        ));
    }

    // 6c. Inclusion proofs & update witnesses (both SHA-256 and BLAKE3).
    let forked_sha_root = forked_arc.root_hash(sha).map_err(|e| e.to_string())?;
    let forked_blake_root = forked_arc.root_hash(blake).map_err(|e| e.to_string())?;
    let k0_path = FieldPath::new(vec![PathStep::key(6, MapKey::from("k0"))]);
    for prove_path in [&p431, &k0_path, &m0_1] {
        let p_sha = forked_arc
            .prove_with(prove_path, sha)
            .map_err(|e| format!("seed {seed}: prove sha {prove_path:?}: {e}"))?;
        if !verify_proof(forked_sha_root, &p_sha, &cfg, mode) {
            return Err(format!(
                "seed {seed}: sha proof failed verification for {prove_path:?}"
            ));
        }
        let p_bl = forked_arc
            .prove_with(prove_path, blake)
            .map_err(|e| format!("seed {seed}: prove blake {prove_path:?}: {e}"))?;
        if !verify_proof(forked_blake_root, &p_bl, &cfg, mode) {
            return Err(format!(
                "seed {seed}: blake proof failed verification for {prove_path:?}"
            ));
        }
    }
    if mode == RedactionMode::None {
        let w_val = FieldValue::Scalar(gen_scalar(rng));
        let single_diff = FieldDiff::new(vec![FieldEdit::set(p431.clone(), w_val.clone())]);
        let witness = forked_arc
            .witness_update(&p431, &EditOp::Set(w_val), sha)
            .map_err(|e| format!("seed {seed}: witness_update: {e}"))?;
        let next_root = verify_and_update_root_sha256(forked_sha_root, &witness, &cfg)
            .map_err(|e| format!("seed {seed}: verify_and_update_root: {e}"))?;
        let expected_arc = forked_arc.fork(&single_diff).map_err(|e| e.to_string())?;
        let expected_sha_root = expected_arc.root_hash(sha).map_err(|e| e.to_string())?;
        if next_root != expected_sha_root {
            return Err(format!("seed {seed}: witness_update root mismatch"));
        }
        let batch_w = forked_arc
            .witness_batch(&single_diff, sha)
            .map_err(|e| format!("seed {seed}: witness_batch: {e}"))?;
        let batch_root = verify_and_update_batch_sha256(forked_sha_root, &batch_w, &cfg)
            .map_err(|e| format!("seed {seed}: verify_and_update_batch: {e}"))?;
        if batch_root != expected_sha_root {
            return Err(format!("seed {seed}: witness_batch root mismatch"));
        }
        let abs = forked_arc
            .prove_map_absence(&FieldPath::fields(&[6]), &MapKey::from("absent-k"), sha)
            .map_err(|e| format!("seed {seed}: prove_map_absence: {e}"))?;
        if !verify_map_field_absence(forked_sha_root, &abs, &cfg) {
            return Err(format!("seed {seed}: verify_map_field_absence failed"));
        }
    }

    // 6d. Selection & drop parity + hydrating select.
    let sk_of = |arc: &ProtoArc, path: &[u32]| -> ScalarKind {
        match arc.get(&FieldPath::fields(path)).ok().flatten() {
            Some(FieldValue::Scalar(s)) => scalar_kind(s),
            _ => ScalarKind::Uint64,
        }
    };
    let mut kinds = FieldKindTable::new();
    let root_id = kinds.root();
    let child_id = kinds.message();
    let leaf_id = kinds.message();
    kinds
        .field(
            leaf_id,
            1,
            FieldKind::Singular(ValueKind::Scalar(sk_of(forked_arc, &[4, 3, 1]))),
        )
        .unwrap()
        .field(leaf_id, 2, FieldKind::Singular(ValueKind::String))
        .unwrap()
        .field(leaf_id, 3, FieldKind::Singular(ValueKind::Bytes))
        .unwrap()
        .field(
            child_id,
            1,
            FieldKind::Singular(ValueKind::Scalar(sk_of(forked_arc, &[4, 1]))),
        )
        .unwrap()
        .field(child_id, 2, FieldKind::Singular(ValueKind::String))
        .unwrap()
        .field(
            child_id,
            3,
            FieldKind::Singular(ValueKind::Message(leaf_id)),
        )
        .unwrap()
        .field(
            root_id,
            1,
            FieldKind::Singular(ValueKind::Scalar(sk_of(forked_arc, &[1]))),
        )
        .unwrap()
        .field(root_id, 2, FieldKind::Singular(ValueKind::String))
        .unwrap()
        .field(root_id, 3, FieldKind::Singular(ValueKind::Bytes))
        .unwrap()
        .field(
            root_id,
            4,
            FieldKind::Singular(ValueKind::Message(child_id)),
        )
        .unwrap()
        .field(
            root_id,
            5,
            FieldKind::List(ValueKind::Scalar(ScalarKind::Int32)),
        )
        .unwrap()
        .field(
            root_id,
            6,
            FieldKind::Map(ValueKind::Scalar(ScalarKind::Uint64)),
        )
        .unwrap()
        .field(root_id, 7, FieldKind::List(ValueKind::Message(leaf_id)))
        .unwrap()
        .field(root_id, 8, FieldKind::Map(ValueKind::Message(leaf_id)))
        .unwrap();

    let sel_paths = vec![
        FieldPath::fields(&[1]),
        FieldPath::fields(&[2]),
        p431.clone(),
    ];
    let drop_paths = vec![FieldPath::fields(&[2])];
    let masked = forked_arc
        .apply(&Mask::new(sel_paths.clone(), drop_paths.clone()), &kinds)
        .map_err(|e| format!("seed {seed}: mask apply: {e}"))?;
    let chained = forked_arc
        .select(&sel_paths, &kinds)
        .and_then(|s| s.drop(&drop_paths, &kinds))
        .map_err(|e| format!("seed {seed}: select+drop chain: {e}"))?;
    if masked.root_hash(sha) != chained.root_hash(sha) {
        return Err(format!("seed {seed}: select+drop chain != single Mask"));
    }
    let hyd_sel = cold_arc
        .select_hydrating(
            &[FieldPath::fields(&[1]), p431.clone()],
            &kinds,
            &*cached_store,
            &opts,
        )
        .map_err(|e| format!("seed {seed}: select_hydrating: {e}"))?;
    if !field_values_bit_equal(
        hyd_sel.get(&p431).map_err(|e| e.to_string())?,
        forked_arc.get(&p431).map_err(|e| e.to_string())?,
    ) {
        return Err(format!("seed {seed}: select_hydrating 4.3.1 mismatch"));
    }

    // 6e. ProtoDraft + diff_codec roundtrip.
    let mut draft = ProtoDraft::new(base_arc.root());
    draft
        .set_field(2, FieldValue::string(gen_string(rng, 10)))
        .map_err(|e| format!("seed {seed}: draft set_field: {e}"))?;
    draft
        .push_field(5, FieldValue::Scalar(Scalar::Int32(42)))
        .map_err(|e| format!("seed {seed}: draft push_field: {e}"))?;
    let draft_diff = draft.finish();
    let encoded_diff = draft_diff
        .encode()
        .map_err(|e| format!("seed {seed}: FieldDiff encode: {e}"))?;
    let decoded_diff = FieldDiff::decode(&encoded_diff, cfg, mode)
        .map_err(|e| format!("seed {seed}: FieldDiff decode: {e}"))?;
    if decoded_diff != draft_diff {
        return Err(format!("seed {seed}: FieldDiff codec roundtrip mismatch"));
    }

    // 6f. MerkleCollection & MerkleMap proofs/witnesses (every 4th seed to keep canary sweep <1s).
    if seed.is_multiple_of(4) {
        let pcfg = protoarc_tree::provisional_chunk_config();
        let leaves: Vec<ProtoNode> = (0..5)
            .map(|_| gen_leaf_msg(rng, RedactionMode::None, pcfg))
            .collect();
        let col = MerkleCollection::from_leaves(leaves).map_err(|e| e.to_string())?;
        let col_fork = col
            .fork_leaf(
                2,
                &[PathStep::field(1)],
                EditOp::Set(FieldValue::Scalar(Scalar::Int32(99))),
            )
            .map_err(|e| e.to_string())?;
        let col_proof = col_fork
            .prove(2, &[PathStep::field(1)])
            .map_err(|e| e.to_string())?;
        if !verify_collection_proof(col_fork.tree_hash(), &col_proof, &pcfg) {
            return Err(format!("seed {seed}: MerkleCollection proof failed"));
        }

        let mut mmap = MerkleMap::from_entries((0..6).map(|i| {
            (
                MapKey::from(format!("mk{i}")),
                FieldValue::Scalar(Scalar::Uint64(i as u64)),
            )
        }))
        .map_err(|e| e.to_string())?;
        mmap = mmap
            .insert(
                MapKey::from("mk_new"),
                FieldValue::Scalar(Scalar::Uint64(777)),
            )
            .map_err(|e| e.to_string())?;
        mmap = mmap.remove(&MapKey::from("mk0"));
        let inc = mmap
            .prove_inclusion(&MapKey::from("mk_new"), sha)
            .map_err(|e| e.to_string())?;
        if !verify_keyed_map_inclusion(mmap.tree_hash(), &inc, &pcfg) {
            return Err(format!("seed {seed}: MerkleMap inclusion failed"));
        }
        let abs = mmap
            .prove_absence(&MapKey::from("mk0"), sha)
            .map_err(|e| e.to_string())?;
        if !verify_keyed_map_absence(mmap.tree_hash(), &abs, &pcfg) {
            return Err(format!("seed {seed}: MerkleMap absence failed"));
        }
        let upd_val = FieldValue::Scalar(Scalar::Uint64(888));
        let kw = mmap
            .witness_update(&MapKey::from("mk_new"), Some(&upd_val), sha)
            .map_err(|e| e.to_string())?;
        let next_map = mmap
            .insert(MapKey::from("mk_new"), upd_val)
            .map_err(|e| e.to_string())?;
        let got_root = verify_and_update_keyed_map_sha256(mmap.tree_hash(), &kw, &pcfg)
            .map_err(|e| e.to_string())?;
        if got_root != next_map.tree_hash() {
            return Err(format!("seed {seed}: MerkleMap witness update mismatch"));
        }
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
        Canary::SkipDeterministicCacheSharding => "ShardedLru cache stats diverged",
        Canary::SkipNodeCacheVerifiedCheck => {
            "unverified NodeCache entry was returned to require_verified caller"
        }
        Canary::SkipNodeCacheModeIsolation => {
            "NodeCache leaked RedactionMode::None entry to PlainHash caller"
        }
    }
}

/// Run all 11 guard-drop canaries across every seed in `start..start + count` and fail if any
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

/// Deterministic high-churn beam-search CoW fork/drop workload simulating in-circuit frontier search:
/// runs `rounds` of beam expansion (`beam_width * branch_factor` CoW forks per round), scores with
/// checked integer arithmetic, tie-breaks canonically by `(score_desc, root_hash_asc)`, and exercises
/// a bounded `CachedBlockStore` so both winning `TreeHash` and `CacheStats` are 100% reproducible.
pub fn beam_search_fork_churn_once(
    seed: u64,
    rounds: usize,
    beam_width: usize,
    branch_factor: usize,
) -> Result<(TreeHash, protoarc_tree::CacheStats), String> {
    let mut rng = SimRng::new(seed);
    let cfg = sim_chunk_config();
    let mode = RedactionMode::PlainHash;
    let base_fields = gen_fields(&mut rng, mode, cfg);
    let root_arc = make_arc(mode, cfg, base_fields);

    let backing = Arc::new(SimStore::default());
    let cache = protoarc_tree::CachedBlockStore::with_shards(backing, 512, 8);

    // Beam state: (score_i64, root_hash, ProtoArc)
    let init_hash = root_arc
        .try_tree_hash()
        .map_err(|e| format!("init hash: {e}"))?;
    let mut beam: Vec<(i64, TreeHash, ProtoArc)> = vec![(0, init_hash, root_arc)];

    for round in 0..rounds {
        let mut candidates: Vec<(i64, TreeHash, ProtoArc)> =
            Vec::with_capacity(beam.len() * branch_factor);
        for (parent_score, _, parent_arc) in &beam {
            for b in 0..branch_factor {
                let delta = ((round as i64).wrapping_mul(17) ^ (b as i64).wrapping_mul(31)) & 0x3f;
                let next_score = parent_score
                    .checked_add(delta)
                    .ok_or_else(|| "checked score overflow".to_string())?;
                let next_val = (round as i64) * 1000 + (b as i64);
                let diff = FieldDiff::new(vec![FieldEdit::set(
                    FieldPath::fields(&[1]),
                    FieldValue::Scalar(Scalar::Int64(next_val)),
                )]);
                let forked = parent_arc
                    .fork(&diff)
                    .map_err(|e| format!("fork set: {e}"))?;
                let h = forked
                    .try_tree_hash()
                    .map_err(|e| format!("fork hash: {e}"))?;
                let payload: Arc<[u8]> = Arc::from(h.as_bytes().to_vec().into_boxed_slice());
                cache
                    .put(h, payload)
                    .map_err(|e| format!("cache put: {e}"))?;
                let _ = cache.get(&h).map_err(|e| format!("cache get: {e}"))?;
                candidates.push((next_score, h, forked));
            }
        }
        // Canonical total order: highest score first, lowest TreeHash on tie.
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        candidates.truncate(beam_width);
        beam = candidates;
    }

    let winner = beam.first().map(|(_, h, _)| *h).ok_or("empty beam")?;
    Ok((winner, cache.stats()))
}
