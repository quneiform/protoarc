// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real Rust WebAssembly runtime powering the interactive ProtoArc 0.9.2 guided tour.
//!
//! Every lab handler executes genuine ProtoArc 0.9.2 crates (`protoarc-rule`, `protoarc-tree`,
//! `protoarc-wire`, `protoarc-view`, `protoarc-arcstar`, and `protoarc-layout`) over one
//! unifying schema (`proto/tour_world.proto` + `proto/tour_telemetry.proto`) with zero `serde`,
//! zero `wasm-bindgen`, and zero unsafe code on non-`wasm32` targets.

#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use buffa::Message as _;
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use bytes::Bytes;
use protoarc::layout::{LayoutScheme, from_layout, to_layout};
use protoarc::prelude::*;
use protoarc::rule::{ProofValue, derived_index_count_path};
use protoarc::wire_codec::json::{encode_json_value, parse_json_value};
use protoarc::wire_codec::json_schema::message_to_json_schema_string_with_fds;
use protoarc::{
    BlockKind, BlockStore, ClassEpochKey, EncryptedBlockStore, EpochSaltKey, HydrationDemand,
    MortonBox, OrderedDelta, OrderedKey, OrderedProtoMap, SaltedRecordTree, Sha256Hasher,
    StoreError, UseClassSieve, encode_node_block_with, extract_protoarc_children,
    extract_use_class_sieve, fold_cold_roots, prove_cold_morton_box, verify_morton_box_proof,
    verify_salted_leaf_proof,
};

/// Embedded compiled `FileDescriptorSet` for `tour_world.proto` and `tour_telemetry.proto`.
pub const TOUR_FDS_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/tour.fds"));

/// Raw source of `proto/tour_world.proto` shown directly in Section 3 of the tour.
pub const TOUR_WORLD_PROTO_SRC: &str = include_str!("../proto/tour_world.proto");

/// Raw source of `proto/tour_telemetry.proto` shown in Section 9 of the tour.
pub const TOUR_TELEMETRY_PROTO_SRC: &str = include_str!("../proto/tour_telemetry.proto");

const WORLD_MESSAGE: &str = "tour.sim.v1.WorldState";
const SIM_WORLD_MESSAGE: &str = "tour.sim.v1.SimWorld";
const TELEMETRY_MESSAGE: &str = "tour.telemetry.v1.TelemetryFrame";
const DERIVED_IDX_NAME: &str = "by_biome";

fn shared_pool() -> &'static DescriptorPool {
    static POOL: OnceLock<DescriptorPool> = OnceLock::new();
    POOL.get_or_init(|| {
        DescriptorPool::decode(TOUR_FDS_BYTES)
            .expect("embedded tour.fds must decode into DescriptorPool")
    })
}

fn shared_sieve() -> &'static UseClassSieve {
    static SIEVE: OnceLock<UseClassSieve> = OnceLock::new();
    SIEVE.get_or_init(|| {
        let fds = FileDescriptorSet::decode_from_slice(TOUR_FDS_BYTES)
            .expect("embedded tour.fds must decode");
        extract_use_class_sieve(&fds, WORLD_MESSAGE)
            .expect("tour.sim.v1.WorldState sieve must extract")
    })
}

fn alg_from_name(name: &str) -> Box<dyn HasherAlg> {
    match name {
        "blake3" => Box::new(Blake3Alg::new()),
        "keccak256" => Box::new(Keccak256Alg::new()),
        _ => Box::new(Sha256Alg::new()),
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn short_hash(h: TreeHash) -> String {
    let full = h.to_string();
    if let Some((prefix, hex)) = full.split_once(':')
        && hex.len() >= 16
    {
        return format!("{prefix}:{}..{}", &hex[..12], &hex[hex.len() - 4..]);
    }
    full
}

fn json_obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn jstr(s: impl Into<String>) -> JsonValue {
    JsonValue::String(s.into())
}

fn ju64(v: u64) -> JsonValue {
    JsonValue::Number(v.to_string())
}

fn jbool(v: bool) -> JsonValue {
    JsonValue::Bool(v)
}

fn get_str<'a>(req: &'a JsonValue, key: &str, default: &'a str) -> &'a str {
    req.get(key).and_then(JsonValue::as_str).unwrap_or(default)
}

fn get_u64(req: &JsonValue, key: &str, default: u64) -> u64 {
    req.get(key)
        .and_then(|v| match v {
            JsonValue::Number(n) => n.parse::<u64>().ok(),
            JsonValue::String(s) => s.parse::<u64>().ok(),
            _ => None,
        })
        .unwrap_or(default)
}

fn get_bool(req: &JsonValue, key: &str, default: bool) -> bool {
    req.get(key).and_then(JsonValue::as_bool).unwrap_or(default)
}

fn make_terrain_bytes(len: usize) -> Bytes {
    let mut buf = Vec::with_capacity(len);
    for i in 0..len {
        let mixed = i.wrapping_mul(31) ^ (i >> 8).wrapping_mul(17) ^ (i >> 12).wrapping_mul(53);
        buf.push((mixed.wrapping_add(7) & 0xFF) as u8);
    }
    Bytes::from(buf)
}

/// Build the tour's canonical `WorldState` `ProtoArc`.
#[allow(clippy::too_many_arguments)]
fn build_world_arc(
    mode: RedactionMode,
    biome: &str,
    storm_active: bool,
    tick: u64,
    weather: &str,
    phase: &str,
    formation: &str,
    rng_seed: &str,
    terrain_len: usize,
) -> ProtoArc {
    let mut env = BTreeMap::new();
    env.insert(1, FieldValue::Scalar(Scalar::Uint64(tick)));
    env.insert(2, FieldValue::string(weather));
    env.insert(3, FieldValue::string(phase));

    let mut intel = BTreeMap::new();
    intel.insert(1, FieldValue::string("Commander Nova"));
    intel.insert(2, FieldValue::string("ALPHA-7"));
    intel.insert(3, FieldValue::string(formation));

    let mut vault = BTreeMap::new();
    vault.insert(
        1,
        FieldValue::string("Capture ridge relay before tick 6000"),
    );
    vault.insert(2, FieldValue::string(rng_seed));

    let mut root = BTreeMap::new();
    root.insert(1, FieldValue::Scalar(Scalar::Uint64(4091)));
    root.insert(2, FieldValue::Scalar(Scalar::Uint64(6)));
    root.insert(3, FieldValue::Scalar(Scalar::Uint64(8)));
    root.insert(4, FieldValue::string(biome));
    root.insert(5, FieldValue::Scalar(Scalar::Bool(storm_active)));
    root.insert(
        6,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(mode, env, Vec::new()))),
    );
    root.insert(7, FieldValue::Bytes(make_terrain_bytes(terrain_len)));
    root.insert(
        8,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(mode, intel, Vec::new()))),
    );
    root.insert(
        9,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(mode, vault, Vec::new()))),
    );

    ProtoArc::from_node(Arc::new(ProtoNode::new(mode, root, Vec::new())))
}

struct ServiceSpec {
    id: &'static str,
    name: &'static str,
    mask_plain: &'static str,
    fields: &'static [&'static str],
    mask: RegionMask,
    deriv: DerivationId,
}

struct ServiceResult {
    id: &'static str,
    name: &'static str,
    mask_plain: &'static str,
    fields: &'static [&'static str],
    overlapped: bool,
    cache_hit: bool,
    prev_hash: String,
    curr_hash: String,
}

/// Stateful tour runtime held inside WASM linear memory (or directly in native unit tests).
pub struct TourRuntime {
    // Section 6: Live Simulation World + real DerivedCache<Bytes> across 3 watching subsystems
    cache: DerivedCache<Bytes>,
    sim_world: ProtoArc,
    sim_version: u64,
    sim_biome_idx: usize,
    sim_storm: bool,
    sim_tick: u64,
    sim_phase_idx: usize,
    sim_terrain_rev: u64,
    sim_formation_idx: usize,
    sim_seed_rev: u64,
    sim_last_field: String,
    sim_last_desc: String,
    sim_total_hits: u64,
    sim_total_recomputes: u64,
    sim_prev_hashes: [String; 3],
    sim_last_services: Vec<ServiceResult>,

    // Section 10: Live `Radix16V1` ledger + `CommittedDerivedIndex` + encrypted domain store
    zk_state: ProtoArc,
    zk_index: CommittedDerivedIndex,
    zk_cut_seq: u64,
    zk_count: u64,
    zk_schema_digest: [u8; 32],
    zk_last_verdict: String,
    padb_enc: Option<EncryptedBlockStore<MemStore>>,
    padb_enc_key: ClassEpochKey,
    padb_enc_root: TreeHash,
    padb_pub_arc: ProtoArc,
    padb_enc_reads: u64,
}

impl Default for TourRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl TourRuntime {
    pub fn new() -> Self {
        let initial_state = build_zk_ledger(32);
        let initial_index = build_zk_index(&initial_state, [0x42; 32], 10);
        let init_world = build_world_arc(
            RedactionMode::None,
            "highlands",
            true,
            4900,
            "clear",
            "planning",
            "wedge",
            "SEED-4091-A",
            512,
        );
        let mut rt = Self {
            cache: DerivedCache::new(),
            sim_world: init_world.clone(),
            sim_version: 1,
            sim_biome_idx: 0,
            sim_storm: true,
            sim_tick: 4900,
            sim_phase_idx: 0,
            sim_terrain_rev: 1,
            sim_formation_idx: 0,
            sim_seed_rev: 0,
            sim_last_field: String::new(),
            sim_last_desc: String::new(),
            sim_total_hits: 0,
            sim_total_recomputes: 0,
            sim_prev_hashes: [String::new(), String::new(), String::new()],
            sim_last_services: Vec::new(),
            zk_state: initial_state,
            zk_index: initial_index,
            zk_cut_seq: 10,
            zk_count: 32,
            zk_schema_digest: [0x42; 32],
            zk_last_verdict:
                "Ready — click Append World to generate and verify a real zero-serde CutTransitionWitness."
                    .into(),
            padb_enc: None,
            padb_enc_key: ClassEpochKey::derive(&[0xA5; 32], "referee_enclave", 1),
            padb_enc_root: TreeHash::with_algorithm_id(AlgorithmId::SHA256, [0u8; 32]),
            padb_pub_arc: init_world,
            padb_enc_reads: 0,
        };
        rt.reset_sim_cache();
        rt.reset_padb();
        rt
    }

    fn sim_service_specs() -> [ServiceSpec; 3] {
        let p_env = FieldPath::fields(&[6]);
        let p_intel = FieldPath::fields(&[8]);
        let p_vault = FieldPath::fields(&[9]);
        [
            ServiceSpec {
                id: "hud",
                name: "Weather & Clock HUD",
                mask_plain: "env only (tick & phase)",
                fields: &["env.tick", "env.phase"],
                mask: RegionMask::from_path(&p_env),
                deriv: DerivationId::for_proto_wire_exact("WeatherClockHud", None),
            },
            ServiceSpec {
                id: "spectator",
                name: "Spectator Renderer",
                mask_plain: "Whole World minus team_intel & referee_vault",
                fields: &[
                    "biome",
                    "storm_active",
                    "env.tick",
                    "env.phase",
                    "terrain_map",
                ],
                mask: RegionMask::all()
                    .difference(&RegionMask::from_path(&p_intel))
                    .difference(&RegionMask::from_path(&p_vault)),
                deriv: DerivationId::for_proto_wire_exact("SpectatorRenderer", None),
            },
            ServiceSpec {
                id: "referee",
                name: "Fair-Play Referee",
                mask_plain: "team_intel & referee_vault only",
                fields: &["team_intel", "referee_vault"],
                mask: RegionMask::from_path(&p_intel).union(&RegionMask::from_path(&p_vault)),
                deriv: DerivationId::for_proto_wire_exact("FairPlayReferee", None),
            },
        ]
    }

    fn reset_sim_cache(&mut self) {
        self.cache = DerivedCache::new();
        self.cache.set_policy(DerivedCachePolicy {
            max_entries: Some(128),
            max_bytes: None,
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: 4,
            track_cuts: true,
        });
        self.sim_version = 1;
        self.sim_biome_idx = 0;
        self.sim_storm = true;
        self.sim_tick = 4900;
        self.sim_phase_idx = 0;
        self.sim_terrain_rev = 1;
        self.sim_formation_idx = 0;
        self.sim_seed_rev = 0;
        self.sim_total_hits = 0;
        self.sim_total_recomputes = 0;
        self.sim_world = build_world_arc(
            RedactionMode::None,
            "highlands",
            true,
            4900,
            "clear",
            "planning",
            "wedge",
            "SEED-4091-A",
            512,
        );

        // Warm all 3 services on v1 so the first edit shows real cache hits vs. recomputes.
        let specs = Self::sim_service_specs();
        for (i, s) in specs.iter().enumerate() {
            let (_, _, rhash) = self
                .cache
                .memoize_derivation_for_mask(&self.sim_world, &s.mask, s.deriv, || {
                    Ok::<_, ()>(Bytes::from(format!("{}:v1", s.id)))
                })
                .expect("seed sim service cache");
            self.sim_prev_hashes[i] = short_hash(rhash);
        }

        // Apply one real initial edit (rotate referee seed) so the page opens with a live example:
        // 2 cache hits (HUD + Spectator Renderer) and 1 targeted update (Fair-Play Referee).
        let _ = self.apply_sim_edit("referee_vault");
    }

    fn apply_sim_edit(&mut self, target: &str) -> Result<(), String> {
        const BIOMES: [&str; 4] = ["highlands", "coast", "basin", "ridge"];
        const PHASES: [&str; 3] = ["planning", "executing", "resolved"];
        const FORMATIONS: [&str; 4] = ["wedge", "flank", "column", "hold"];

        let (write_path, desc) = match target {
            "biome" => {
                self.sim_biome_idx = (self.sim_biome_idx + 1) % BIOMES.len();
                let b = BIOMES[self.sim_biome_idx];
                let mut draft = ProtoDraft::new(self.sim_world.root());
                draft
                    .set(FieldPath::fields(&[4]), FieldValue::string(b))
                    .map_err(|e| e.to_string())?;
                self.sim_world = self
                    .sim_world
                    .fork(&draft.finish())
                    .map_err(|e| e.to_string())?;
                (FieldPath::fields(&[4]), format!("Changed biome → \"{b}\""))
            }
            "storm_active" => {
                self.sim_storm = !self.sim_storm;
                let mut draft = ProtoDraft::new(self.sim_world.root());
                draft
                    .set(
                        FieldPath::fields(&[5]),
                        FieldValue::Scalar(Scalar::Bool(self.sim_storm)),
                    )
                    .map_err(|e| e.to_string())?;
                self.sim_world = self
                    .sim_world
                    .fork(&draft.finish())
                    .map_err(|e| e.to_string())?;
                (
                    FieldPath::fields(&[5]),
                    format!("Toggled storm_active → {}", self.sim_storm),
                )
            }
            "env.tick" => {
                self.sim_tick += 10;
                let mut draft = ProtoDraft::new(self.sim_world.root());
                draft
                    .set(
                        FieldPath::fields(&[6, 1]),
                        FieldValue::Scalar(Scalar::Uint64(self.sim_tick)),
                    )
                    .map_err(|e| e.to_string())?;
                self.sim_world = self
                    .sim_world
                    .fork(&draft.finish())
                    .map_err(|e| e.to_string())?;
                (
                    FieldPath::fields(&[6, 1]),
                    format!("Advanced env.tick → {}", self.sim_tick),
                )
            }
            "env.phase" => {
                self.sim_phase_idx = (self.sim_phase_idx + 1) % PHASES.len();
                let p = PHASES[self.sim_phase_idx];
                let mut draft = ProtoDraft::new(self.sim_world.root());
                draft
                    .set(FieldPath::fields(&[6, 3]), FieldValue::string(p))
                    .map_err(|e| e.to_string())?;
                self.sim_world = self
                    .sim_world
                    .fork(&draft.finish())
                    .map_err(|e| e.to_string())?;
                (
                    FieldPath::fields(&[6, 3]),
                    format!("Switched env.phase → \"{p}\""),
                )
            }
            "terrain_map" => {
                self.sim_terrain_rev += 1;
                let mut tag = vec![0xA0u8; 16];
                tag[0..8].copy_from_slice(&self.sim_terrain_rev.to_le_bytes());
                let mut patch = PatchTree::new();
                patch
                    .insert_byte_overwrite(FieldPath::fields(&[7]), 0, Bytes::from(tag))
                    .map_err(|e| e.to_string())?;
                self.sim_world = self
                    .sim_world
                    .fork_patch(&patch)
                    .map_err(|e| e.to_string())?;
                (
                    FieldPath::fields(&[7]),
                    format!("Modified 16 B in terrain_map (v{})", self.sim_terrain_rev),
                )
            }
            "team_intel" => {
                self.sim_formation_idx = (self.sim_formation_idx + 1) % FORMATIONS.len();
                let f = FORMATIONS[self.sim_formation_idx];
                let mut draft = ProtoDraft::new(self.sim_world.root());
                draft
                    .set(FieldPath::fields(&[8, 3]), FieldValue::string(f))
                    .map_err(|e| e.to_string())?;
                self.sim_world = self
                    .sim_world
                    .fork(&draft.finish())
                    .map_err(|e| e.to_string())?;
                (
                    FieldPath::fields(&[8, 3]),
                    format!("Updated team_intel.formation → \"{f}\""),
                )
            }
            _ => {
                self.sim_seed_rev += 1;
                let letter = (b'A' + ((self.sim_seed_rev % 26) as u8)) as char;
                let seed = format!("SEED-4091-{letter}");
                let mut draft = ProtoDraft::new(self.sim_world.root());
                draft
                    .set(FieldPath::fields(&[9, 2]), FieldValue::string(&seed))
                    .map_err(|e| e.to_string())?;
                self.sim_world = self
                    .sim_world
                    .fork(&draft.finish())
                    .map_err(|e| e.to_string())?;
                (
                    FieldPath::fields(&[9, 2]),
                    format!("Rotated referee_vault.rng_seed → {seed}"),
                )
            }
        };

        self.sim_version += 1;
        self.sim_last_field = target.to_string();
        self.sim_last_desc = desc;

        let write_mask = RegionMask::from_path(&write_path);
        let specs = Self::sim_service_specs();
        let mut results = Vec::with_capacity(3);
        for (i, s) in specs.iter().enumerate() {
            let overlapped = !s.mask.is_disjoint(&write_mask);
            let ver = self.sim_version;
            let (_, hit, rhash) = self
                .cache
                .memoize_derivation_for_mask(&self.sim_world, &s.mask, s.deriv, || {
                    Ok::<_, ()>(Bytes::from(format!("{}:v{ver}", s.id)))
                })
                .map_err(|e| format!("{e:?}"))?;
            let curr = short_hash(rhash);
            let prev = self.sim_prev_hashes[i].clone();
            self.sim_prev_hashes[i] = curr.clone();
            if hit {
                self.sim_total_hits += 1;
            } else {
                self.sim_total_recomputes += 1;
            }
            results.push(ServiceResult {
                id: s.id,
                name: s.name,
                mask_plain: s.mask_plain,
                fields: s.fields,
                overlapped,
                cache_hit: hit,
                prev_hash: prev,
                curr_hash: curr,
            });
        }
        self.sim_last_services = results;
        Ok(())
    }

    fn reset_padb(&mut self) {
        let key = ClassEpochKey::derive(&[0xA5; 32], "referee_enclave", 1);
        let enc = EncryptedBlockStore::new(MemStore::new(), [0x5C; 32], key.clone());
        let mut vault = BTreeMap::new();
        vault.insert(
            1,
            FieldValue::string("Capture ridge relay before tick 6000"),
        );
        vault.insert(2, FieldValue::string("SEED-4091-A"));
        let vault_node = ProtoNode::new(RedactionMode::None, vault, Vec::new());
        let sha = Sha256Alg::new();
        let root = vault_node.hash_for(&sha).expect("hash referee vault");
        let bytes = encode_node_block_with(&sha, &vault_node).expect("encode referee vault");
        enc.put(root, Bytes::from(bytes)).expect("encrypted put");

        self.padb_enc_key = key;
        self.padb_enc = Some(enc);
        self.padb_enc_root = root;
        self.padb_enc_reads = 0;
    }

    /// Main JSON RPC entrypoint dispatched from both native Rust tests and `wasm32` JS host.
    pub fn handle_json(&mut self, input: &str) -> String {
        let parsed = match parse_json_value(input.as_bytes()) {
            Ok(v) => v,
            Err(e) => {
                return encode_json_value(&json_obj(vec![
                    ("ok", jbool(false)),
                    ("error", jstr(format!("invalid request JSON: {e}"))),
                ]));
            }
        };
        let op = get_str(&parsed, "op", "");
        let res = match op {
            "sharing_scale" => self.op_sharing_scale(&parsed),
            "schema_inspect" => self.op_schema_inspect(&parsed),
            "cow_fork" => self.op_cow_fork(&parsed),
            "disclosure_verify" => self.op_disclosure_verify(&parsed),
            "mask_and_cache" => self.op_mask_and_cache(&parsed),
            "morton_fold" => self.op_morton_fold(&parsed),
            "closure_audit" => self.op_closure_audit(&parsed),
            "multirep_and_arcstar" => self.op_multirep_and_arcstar(&parsed),
            "zk_and_padb" => self.op_zk_and_padb(&parsed),
            other => Err(format!("unknown tour op `{other}`")),
        };
        match res {
            Ok(val) => encode_json_value(&json_obj(vec![("ok", jbool(true)), ("data", val)])),
            Err(msg) => {
                encode_json_value(&json_obj(vec![("ok", jbool(false)), ("error", jstr(msg))]))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Step 0: Real 4-Lever Multi-Step Simulation Rollout (World x Cohort x Steps x Pattern)
    // -----------------------------------------------------------------------
    fn op_sharing_scale(&self, req: &JsonValue) -> Result<JsonValue, String> {
        use std::sync::Mutex;

        type StoreEntry = (TreeHash, Bytes, usize);
        struct RolloutStoreInner {
            idx_of: HashMap<TreeHash, usize>,
            entries: Vec<StoreEntry>,
            current_step: usize,
            step_new_blocks: usize,
            step_new_bytes: usize,
        }
        struct RolloutStore {
            inner: Mutex<RolloutStoreInner>,
        }
        impl RolloutStore {
            fn with_capacity(cap: usize) -> Self {
                Self {
                    inner: Mutex::new(RolloutStoreInner {
                        idx_of: HashMap::with_capacity(cap),
                        entries: Vec::with_capacity(cap),
                        current_step: 0,
                        step_new_blocks: 0,
                        step_new_bytes: 0,
                    }),
                }
            }
            fn begin_step(&self, step: usize) {
                let mut g = self.inner.lock().unwrap();
                g.current_step = step;
                g.step_new_blocks = 0;
                g.step_new_bytes = 0;
            }
            fn take_step_delta(&self) -> (usize, usize) {
                let g = self.inner.lock().unwrap();
                (g.step_new_blocks, g.step_new_bytes)
            }
            fn into_parts(self) -> (HashMap<TreeHash, usize>, Vec<StoreEntry>) {
                let inner = self.inner.into_inner().unwrap();
                (inner.idx_of, inner.entries)
            }
        }
        impl BlockStore for RolloutStore {
            fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
                let g = self.inner.lock().unwrap();
                Ok(g.idx_of.get(hash).map(|&i| g.entries[i].1.clone()))
            }
            fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
                let mut g = self.inner.lock().unwrap();
                let next_idx = g.entries.len();
                let st = g.current_step;
                if let std::collections::hash_map::Entry::Vacant(e) = g.idx_of.entry(hash) {
                    let len = bytes.len();
                    e.insert(next_idx);
                    g.entries.push((hash, bytes, st));
                    g.step_new_blocks += 1;
                    g.step_new_bytes += len;
                }
                Ok(())
            }
            fn put_many(&self, blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
                let mut g = self.inner.lock().unwrap();
                let st = g.current_step;
                for (hash, bytes) in blocks {
                    let next_idx = g.entries.len();
                    if let std::collections::hash_map::Entry::Vacant(e) = g.idx_of.entry(*hash) {
                        let len = bytes.len();
                        e.insert(next_idx);
                        g.entries.push((*hash, bytes.clone(), st));
                        g.step_new_blocks += 1;
                        g.step_new_bytes += len;
                    }
                }
                Ok(())
            }
            fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
                Ok(self.inner.lock().unwrap().idx_of.contains_key(hash))
            }
        }

        fn splitmix64(mut x: u64) -> u64 {
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^ (x >> 31)
        }

        fn make_region(
            region_idx: usize,
            pop: u64,
            supply: u64,
            owner: &str,
            activity: &str,
            tag: &str,
        ) -> ProtoNode {
            let mut m = BTreeMap::new();
            m.insert(1, FieldValue::Scalar(Scalar::Uint64(pop)));
            m.insert(2, FieldValue::Scalar(Scalar::Uint64(supply)));
            m.insert(3, FieldValue::string(owner));
            m.insert(4, FieldValue::string(activity));
            m.insert(
                5,
                FieldValue::string(format!(
                    "r{region_idx:04}:{tag}:pop={pop}:sup={supply}:act={activity}"
                )),
            );
            ProtoNode::new(RedactionMode::None, m, Vec::new())
        }

        let world_size = match get_u64(req, "world_size", 256) {
            0..=32 => 16usize,
            33..=128 => 64,
            129..=512 => 256,
            _ => 1024,
        };
        let cohort_size = match get_u64(req, "cohort_size", get_u64(req, "branches", 32)) {
            0..=2 => 1usize,
            3..=16 => 8,
            17..=48 => 32,
            _ => 64,
        };
        // Arbitrary step count (1..=100) so users can explore short or long horizons freely.
        let steps = get_u64(req, "steps", 12).clamp(1, 100) as usize;
        let pattern = match get_str(req, "pattern", "branching") {
            "beam" => "beam",
            "localized" => "localized",
            "scattered" => "scattered",
            "convergent" => "convergent",
            _ => "branching",
        };
        let auth_sync = get_bool(req, "auth_sync", pattern == "beam");
        let alg = alg_from_name(get_str(req, "alg", "blake3"));
        let cfg = protoarc::provisional_chunk_config();

        fn is_epoch_boundary(t: usize, steps: usize) -> bool {
            if steps < 2 || t == 0 || t >= steps {
                return false;
            }
            if steps == 2 {
                return t == 1;
            }
            if steps == 3 {
                return t == 2;
            }
            let stride = if steps <= 6 {
                2
            } else if steps <= 14 {
                4
            } else if steps <= 30 {
                8
            } else if steps <= 64 {
                16
            } else {
                20
            };
            t.is_multiple_of(stride)
        }

        // Partition ticks 1..=steps into deterministic epochs aligned with epoch boundaries.
        let mut epoch_ranges: Vec<(usize, usize)> = Vec::new();
        let mut ep_start = 1usize;
        for t in 1..=steps {
            if is_epoch_boundary(t, steps) || t == steps {
                epoch_ranges.push((ep_start, t));
                ep_start = t + 1;
            }
        }
        let mut step_epoch: Vec<usize> = vec![0; steps + 1];
        for (idx, &(s0, s1)) in epoch_ranges.iter().enumerate() {
            for item in step_epoch.iter_mut().take(s1 + 1).skip(s0) {
                *item = idx + 1;
            }
        }

        // Build t=0 SimWorld with a real Radix-16 MerkleMap of `world_size` mutable regions.
        let owners = ["alpha", "beta", "neutral", "guild"];
        let region_keys: Vec<String> = (0..world_size).map(|r| format!("r{r:04}")).collect();
        let region_map_keys: Vec<MapKey> = region_keys
            .iter()
            .map(|k| MapKey::String(k.clone()))
            .collect();
        let key_to_region: HashMap<&str, usize> = region_keys
            .iter()
            .enumerate()
            .map(|(r, k)| (k.as_str(), r))
            .collect();
        let region_paths: Vec<FieldPath> = region_map_keys
            .iter()
            .map(|mk| FieldPath::new(vec![PathStep::key(3, mk.clone())]))
            .collect();
        let mut init_entries = Vec::with_capacity(world_size);
        let mut base_region_hashes = Vec::with_capacity(world_size);
        let mut region_leaf_of_hash: HashMap<TreeHash, usize> = HashMap::with_capacity(world_size);
        for (r, key) in region_keys.iter().enumerate() {
            let node = make_region(
                r,
                100 + ((r as u64) * 7) % 900,
                500 + ((r as u64) * 13) % 400,
                owners[r % owners.len()],
                "idle",
                "t0",
            );
            let rh = node.hash_for(alg.as_ref()).map_err(|e| e.to_string())?;
            base_region_hashes.push(rh);
            region_leaf_of_hash.insert(rh, r);
            init_entries.push((
                MapKey::String(key.clone()),
                FieldValue::Message(NodeRef::Hot(Arc::new(node))),
            ));
        }

        let mm = MerkleMap::from_entries_with_chunk_config(init_entries, cfg)
            .map_err(|e| e.to_string())?;
        let base_world = ProtoArc::from_node(Arc::new(
            ProtoNode::with_config_and_scheme(
                protoarc::rule::NodeKind::Message,
                RedactionMode::None,
                MapScheme::Radix16V1 { threshold: 0 },
                BTreeMap::from([
                    (1, FieldValue::Scalar(Scalar::Uint64(4091))),
                    (2, FieldValue::Scalar(Scalar::Uint64(0))),
                    (3, FieldValue::MerkleMap(Arc::new(mm))),
                ]),
                Vec::new(),
                cfg,
            )
            .map_err(|e| e.to_string())?,
        ));

        // Real canonical flat Protobuf wire byte size of a single SimWorld snapshot.
        let pool = shared_pool();
        let sim_desc = pool
            .message_by_name(SIM_WORLD_MESSAGE)
            .ok_or_else(|| "SimWorld missing from FDS".to_string())?;
        let flat_wire_one = protoarc::wire_codec::to_wire_with_scheme(
            &CanonicalScheme,
            pool,
            sim_desc,
            &base_world,
        )
        .map_err(|e| e.to_string())?
        .len();

        let est_blocks = (world_size * 2 + steps * cohort_size * 9).min(80_000);
        let store = RolloutStore::with_capacity(est_blocks);
        store.begin_step(0);
        let base_roots = base_world
            .dehydrate_with(&[alg.as_ref()], &store)
            .map_err(|e| e.to_string())?;
        let base_root = *base_roots
            .get(&alg.algorithm_id())
            .ok_or_else(|| "base root missing".to_string())?;
        let (base_new_blocks, base_new_bytes) = store.take_step_delta();

        #[derive(Clone)]
        struct RegionGrid {
            hashes: Vec<TreeHash>,
            steps: Vec<u16>,
            auth_flags: Vec<bool>,
        }
        impl RegionGrid {
            fn initial(base_hashes: &[TreeHash]) -> Self {
                Self {
                    hashes: base_hashes.to_vec(),
                    steps: vec![0u16; base_hashes.len()],
                    auth_flags: vec![false; base_hashes.len()],
                }
            }
            fn record_edit(&mut self, r: usize, h: TreeHash, step: usize, is_auth: bool) {
                self.hashes[r] = h;
                self.steps[r] = step as u16;
                self.auth_flags[r] = is_auth;
            }
        }

        struct SimNodeMeta {
            id: usize,
            parent_id: Option<usize>,
            step: usize,
            lane: usize,
            root: TreeHash,
            status: &'static str,
            score: u64,
            auth_region: Option<String>,
            label: String,
            new_blocks: usize,
            new_bytes: usize,
            grid: Option<RegionGrid>,
        }

        struct AuthEventMeta {
            step: usize,
            region: String,
            conflicts: usize,
            rebased: usize,
        }

        #[derive(Clone)]
        struct TimelineSlot {
            arc: ProtoArc,
            node_id: Option<usize>,
            touched_bits: [u64; 16],
            leased_regions: Vec<(u16, u16)>,
            score: u64,
            alive: bool,
            root: TreeHash,
            grid: Option<RegionGrid>,
        }

        #[inline]
        fn bit_set(bits: &mut [u64; 16], r: usize) {
            bits[r >> 6] |= 1u64 << (r & 63);
        }

        #[inline]
        fn lease_upsert(lr: &mut Vec<(u16, u16)>, r: usize, step: usize) {
            let r16 = r as u16;
            let s16 = step as u16;
            if let Some(entry) = lr.iter_mut().find(|(k, _)| *k == r16) {
                entry.1 = s16;
            } else {
                lr.push((r16, s16));
            }
        }

        fn bits_to_region_mask(bits: &[u64; 16], paths: &[FieldPath]) -> RegionMask {
            let mut selected = Vec::new();
            for (word_idx, &word) in bits.iter().enumerate() {
                let mut w = word;
                while w != 0 {
                    let tz = w.trailing_zeros() as usize;
                    let r = (word_idx << 6) | tz;
                    if let Some(p) = paths.get(r) {
                        selected.push(p);
                    }
                    w &= w - 1;
                }
            }
            RegionMask::from_paths(selected)
        }

        fn prev_region_hash(arc: &ProtoArc, key: &MapKey, alg: &dyn HasherAlg) -> Option<TreeHash> {
            let FieldValue::MerkleMap(mm) = arc.root().fields().get(&3)? else {
                return None;
            };
            let FieldValue::Message(NodeRef::Hot(node)) = mm.get(key)? else {
                return None;
            };
            node.hash_for(alg).ok()
        }

        // Sliding active-lease window per live beam (also flushed at every epoch boundary) so hot
        // RAM stays tightly bounded to the active working set even over 64–100 ticks.
        let lease_ttl: usize = if cohort_size >= 32 {
            2
        } else if cohort_size >= 8 {
            3
        } else {
            4
        };

        // Real ProtoArc `HydrationDemand` (`MaskTree<i64>`) tracks reference-counted region leases.
        // At t=0 the base world starts hot in RAM (`RegionMask::all()`). From t=1 onward, each live
        // timeline holds leases strictly on its active sliding working set; untouched t=0 regions,
        // pruned/conflicted branches, expired TTL entries, and prior-epoch working sets drop to
        // refcount 0 and dehydrate to 32-byte `ColdRef` stubs in CAS.
        let mut hyd_demand = HydrationDemand::new();
        hyd_demand.apply_region_delta(&RegionMask::all(), 1);
        let mut t0_all_leased = true;
        let mut prev_lease_counts: Vec<i64> = vec![0; world_size];
        let mut step_hot_flags: Vec<Vec<bool>> = vec![Vec::new(); steps + 1];
        step_hot_flags[0] = vec![true; world_size];
        let mut step_dehydrated_count: Vec<usize> = vec![0; steps + 1];

        let snapshot_hot_flags = |hd: &HydrationDemand| -> Vec<bool> {
            let active = hd.active_region();
            let mut flags = vec![false; world_size];
            if active.is_all() {
                flags.fill(true);
            } else if let Some(keys) = active.explicit_map_keys(3) {
                for k in keys {
                    if let MapKey::String(ref ks) = k
                        && let Some(&r_idx) = key_to_region.get(ks.as_str())
                    {
                        flags[r_idx] = true;
                    }
                }
            } else {
                for (r, p) in region_paths.iter().enumerate() {
                    if hd.count_at(p) > 0 {
                        flags[r] = true;
                    }
                }
            }
            flags
        };

        // Sync `HydrationDemand` once per tick via `apply_path_deltas` + `apply_region_delta`,
        // updating `MaskTree<i64>` in O(|changed regions|) with a single `active_region()` scan.
        let sync_hydration_demand = |hd: &mut HydrationDemand,
                                     prev_counts: &mut Vec<i64>,
                                     t0_leased: &mut bool,
                                     slots_now: &[TimelineSlot]|
         -> Vec<bool> {
            let mut next_counts = vec![0i64; world_size];
            for slot in slots_now {
                if slot.alive {
                    for &(r, _) in &slot.leased_regions {
                        next_counts[r as usize] += 1;
                    }
                }
            }
            hd.apply_path_deltas((0..world_size).filter_map(|r| {
                let d = next_counts[r] - prev_counts[r];
                (d != 0).then_some((&region_paths[r], d))
            }));
            if *t0_leased {
                hd.apply_region_delta(&RegionMask::all(), -1);
                *t0_leased = false;
            }
            *prev_counts = next_counts;
            snapshot_hot_flags(hd)
        };

        fn make_domain_region(
            region_idx: usize,
            owners: &[&str],
            activities: &[&str],
            owner_pick: usize,
            act_pick: usize,
            tier: u64,
        ) -> ProtoNode {
            // Purely domain-driven state (no branch/timeline ID baked in):
            // 2 rival local factions × 4 activities × 2 tiers per region.
            // Whenever two separate timelines independently reach the same (owner, activity, tier),
            // ProtoArc deduplicates their PA3M block automatically by BLAKE3/SHA-256 content hash.
            let local_owner = owners[(region_idx + (owner_pick % 2)) % owners.len()];
            let act = activities[act_pick % activities.len()];
            let q_tier = (tier % 2) + 1;
            make_region(
                region_idx,
                150 + q_tier * 75,
                450 + q_tier * 100,
                local_owner,
                act,
                &format!("tier{q_tier}"),
            )
        }

        let pick_auth_region =
            |slots: &[TimelineSlot], vis_cap: usize, t: usize, used: &HashSet<usize>| -> usize {
                let mut vis_counts = vec![0usize; world_size];
                let mut all_counts = vec![0usize; world_size];
                let mut vis_alive = 0usize;
                let mut total_alive = 0usize;
                for (idx, s) in slots.iter().enumerate() {
                    if !s.alive {
                        continue;
                    }
                    total_alive += 1;
                    let is_v = idx < vis_cap;
                    if is_v {
                        vis_alive += 1;
                    }
                    for (wi, &word) in s.touched_bits.iter().enumerate() {
                        let mut w = word;
                        while w != 0 {
                            let r = (wi << 6) | (w.trailing_zeros() as usize);
                            if r < world_size {
                                all_counts[r] += 1;
                                if is_v {
                                    vis_counts[r] += 1;
                                }
                            }
                            w &= w - 1;
                        }
                    }
                }
                if vis_alive <= 1 {
                    let touched_any = (0..world_size)
                        .find(|&r| all_counts[r] > 0 && !used.contains(&r))
                        .or_else(|| (0..world_size).find(|&r| all_counts[r] > 0));
                    if (t / 2).is_multiple_of(2) {
                        for cand in 0..world_size {
                            let r = (t * 7 + cand) % world_size;
                            if all_counts[r] == 0 && !used.contains(&r) {
                                return r;
                            }
                        }
                    }
                    return touched_any.unwrap_or((t * 7) % world_size);
                }
                let target = (vis_alive / 3).max(1);
                let mut best_r = None;
                let mut best_key = (true, usize::MAX, usize::MAX);
                for (r, &vc) in vis_counts.iter().enumerate() {
                    if vc >= 1 && vc < vis_alive {
                        let key = (used.contains(&r), vc.abs_diff(target), r);
                        if key < best_key {
                            best_key = key;
                            best_r = Some(r);
                        }
                    }
                }
                if let Some(r) = best_r {
                    return r;
                }
                for (r, &ac) in all_counts.iter().enumerate() {
                    if ac >= 1 && ac < total_alive && !used.contains(&r) {
                        return r;
                    }
                }
                for (r, &ac) in all_counts.iter().enumerate() {
                    if ac >= 1 && ac < total_alive {
                        return r;
                    }
                }
                (t * 11 + 3) % world_size
            };
        let mut used_auth_regions: HashSet<usize> = HashSet::new();

        let mut all_nodes: Vec<SimNodeMeta> = Vec::new();
        let mut step_roots: Vec<Vec<TreeHash>> = vec![Vec::new(); steps + 1];
        let mut live_frontier_roots: Vec<Vec<TreeHash>> = vec![Vec::new(); steps + 1];
        let mut step_score_pruned: Vec<usize> = vec![0; steps + 1];
        let mut step_conflict_pruned: Vec<usize> = vec![0; steps + 1];
        let mut step_rebased: Vec<usize> = vec![0; steps + 1];
        let mut step_auth_region: Vec<Option<String>> = vec![None; steps + 1];
        let mut auth_events: Vec<AuthEventMeta> = Vec::new();
        step_roots[0].push(base_root);
        live_frontier_roots[0].push(base_root);

        let mut region_creator_mask: HashMap<TreeHash, u64> = HashMap::new();
        let mut region_dedup_step: HashMap<TreeHash, usize> = HashMap::new();
        let mut record_creator =
            |base_arc: &ProtoArc, r: usize, h: TreeHash, creator_id: usize, step: usize| {
                if h == base_region_hashes[r] {
                    return;
                }
                if prev_region_hash(base_arc, &region_map_keys[r], alg.as_ref()) == Some(h) {
                    return;
                }
                let mask = region_creator_mask.entry(h).or_insert(0);
                *mask |= 1u64 << (creator_id & 63);
                if mask.count_ones() >= 2 {
                    region_dedup_step.entry(h).or_insert(step);
                }
            };

        all_nodes.push(SimNodeMeta {
            id: 0,
            parent_id: None,
            step: 0,
            lane: 0,
            root: base_root,
            status: "root",
            score: 500,
            auth_region: None,
            label: "t=0 · Initial world".into(),
            new_blocks: base_new_blocks,
            new_bytes: base_new_bytes,
            grid: Some(RegionGrid::initial(&base_region_hashes)),
        });

        let activities = ["harvest", "fortify", "advance", "rebuild"];

        if pattern == "beam" {
            // Live beam search: low-scoring beams die (`pruned`), top survivors fork replacements
            // into freed lanes, and authoritative updates prune overlapping beams (`conflict`)
            // while rebasing non-conflicting futures (`rebased`) via `RegionMask::is_disjoint`.
            let max_vis = cohort_size.min(8);
            let mut auth_base_world = base_world.clone();
            let mut auth_base_grid = RegionGrid::initial(&base_region_hashes);

            let mut slots: Vec<TimelineSlot> = (0..cohort_size)
                .map(|s| TimelineSlot {
                    arc: base_world.clone(),
                    node_id: if s < max_vis { Some(0) } else { None },
                    touched_bits: [0u64; 16],
                    leased_regions: Vec::new(),
                    score: 500,
                    alive: true,
                    root: base_root,
                    grid: if s < max_vis {
                        Some(RegionGrid::initial(&base_region_hashes))
                    } else {
                        None
                    },
                })
                .collect();

            let contested_band = world_size.min(if world_size <= 64 { 10 } else { 14 });

            for t in 1..=steps {
                let epoch_rollover = t > 1 && is_epoch_boundary(t - 1, steps);
                let prev_slots = std::mem::take(&mut slots);
                let mut vis_donors: Vec<usize> =
                    (0..max_vis).filter(|&s| prev_slots[s].alive).collect();
                vis_donors.sort_by(|&a, &b| {
                    prev_slots[b]
                        .score
                        .cmp(&prev_slots[a].score)
                        .then(a.cmp(&b))
                });
                let mut all_donors: Vec<usize> =
                    (0..cohort_size).filter(|&s| prev_slots[s].alive).collect();
                all_donors.sort_by(|&a, &b| {
                    prev_slots[b]
                        .score
                        .cmp(&prev_slots[a].score)
                        .then(a.cmp(&b))
                });

                let mut donor_pick_vis = 0usize;
                let mut donor_pick_all = 0usize;
                let mut next_slots = Vec::with_capacity(cohort_size);
                let mut step_node_indices: Vec<Option<usize>> = vec![None; cohort_size];

                for s in 0..cohort_size {
                    let (parent_slot, spawned_from) = if prev_slots[s].alive {
                        (&prev_slots[s], None)
                    } else if s < max_vis && !vis_donors.is_empty() {
                        let d = vis_donors[donor_pick_vis % vis_donors.len()];
                        donor_pick_vis += 1;
                        (&prev_slots[d], Some(d))
                    } else if !all_donors.is_empty() {
                        let d = all_donors[donor_pick_all % all_donors.len()];
                        donor_pick_all += 1;
                        (&prev_slots[d], Some(d))
                    } else {
                        (&prev_slots[0], None)
                    };

                    let (base_arc, mut touched_bits, base_score, base_pid, base_grid) =
                        if prev_slots[s].alive || spawned_from.is_some() {
                            (
                                &parent_slot.arc,
                                parent_slot.touched_bits,
                                parent_slot.score,
                                parent_slot.node_id,
                                if s < max_vis {
                                    parent_slot.grid.clone()
                                } else {
                                    None
                                },
                            )
                        } else {
                            (
                                &auth_base_world,
                                [0u64; 16],
                                500,
                                if s < max_vis { Some(0) } else { None },
                                if s < max_vis {
                                    Some(auth_base_grid.clone())
                                } else {
                                    None
                                },
                            )
                        };

                    let seed = splitmix64(((t as u64) << 20) ^ ((s as u64) << 7) ^ 0xBEA3_0921);
                    let r1 = (seed as usize) % world_size;
                    let r2_raw = ((seed >> 16) as usize) % contested_band;
                    let r2 = if r2_raw == r1 {
                        (r1 + 1) % world_size
                    } else {
                        r2_raw
                    };

                    let delta_score = 40 + ((seed >> 28) % 90);
                    let score = (base_score / 2) + 250 + delta_score;

                    let n1 = make_domain_region(
                        r1,
                        &owners,
                        &activities,
                        (seed >> 36) as usize,
                        t + s,
                        seed >> 40,
                    );
                    let n2 = make_domain_region(
                        r2,
                        &owners,
                        &activities,
                        (seed >> 44) as usize,
                        (seed >> 48) as usize,
                        seed >> 52,
                    );
                    let h1 = n1.hash_for(alg.as_ref()).map_err(|e| e.to_string())?;
                    let h2 = n2.hash_for(alg.as_ref()).map_err(|e| e.to_string())?;
                    region_leaf_of_hash.insert(h1, r1);
                    region_leaf_of_hash.insert(h2, r2);
                    record_creator(base_arc, r1, h1, s, t);
                    record_creator(base_arc, r2, h2, s, t);

                    let diff = FieldDiff::new(vec![
                        FieldEdit::set(
                            FieldPath::fields(&[2]),
                            FieldValue::Scalar(Scalar::Uint64(t as u64)),
                        ),
                        FieldEdit::set(
                            region_paths[r1].clone(),
                            FieldValue::Message(NodeRef::Hot(Arc::new(n1))),
                        ),
                        FieldEdit::set(
                            region_paths[r2].clone(),
                            FieldValue::Message(NodeRef::Hot(Arc::new(n2))),
                        ),
                    ]);
                    let child_arc = base_arc.fork(&diff).map_err(|e| e.to_string())?;
                    store.begin_step(t);
                    let roots = child_arc
                        .dehydrate_with(&[alg.as_ref()], &store)
                        .map_err(|e| e.to_string())?;
                    let root = *roots
                        .get(&alg.algorithm_id())
                        .ok_or_else(|| "beam root missing".to_string())?;
                    let (nb, nbytes) = store.take_step_delta();
                    step_roots[t].push(root);

                    bit_set(&mut touched_bits, r1);
                    bit_set(&mut touched_bits, r2);

                    let mut leased_regions: Vec<(u16, u16)> = if epoch_rollover {
                        Vec::with_capacity(2)
                    } else if prev_slots[s].alive || spawned_from.is_some() {
                        parent_slot
                            .leased_regions
                            .iter()
                            .copied()
                            .filter(|&(_, lt)| t.saturating_sub(lt as usize) < lease_ttl)
                            .collect()
                    } else {
                        Vec::with_capacity(2)
                    };
                    lease_upsert(&mut leased_regions, r1, t);
                    lease_upsert(&mut leased_regions, r2, t);

                    let mut child_grid = base_grid;
                    if let Some(ref mut g) = child_grid {
                        g.record_edit(r1, h1, t, false);
                        g.record_edit(r2, h2, t, false);
                    }

                    let fork_tag = match spawned_from {
                        Some(d) => format!(" (forked from B#{})", d + 1),
                        None => String::new(),
                    };
                    let pushed_id = if s < max_vis {
                        let nid = all_nodes.len();
                        all_nodes.push(SimNodeMeta {
                            id: nid,
                            parent_id: base_pid,
                            step: t,
                            lane: s,
                            root,
                            status: "active",
                            score,
                            auth_region: None,
                            label: format!(
                                "t={t} · Beam #{}{fork_tag}: r{r1:03}, r{r2:03} (score {score})",
                                s + 1
                            ),
                            new_blocks: nb,
                            new_bytes: nbytes,
                            grid: child_grid.clone(),
                        });
                        step_node_indices[s] = Some(nid);
                        Some(nid)
                    } else {
                        None
                    };

                    next_slots.push(TimelineSlot {
                        arc: child_arc,
                        node_id: pushed_id,
                        touched_bits,
                        leased_regions,
                        score,
                        alive: true,
                        root,
                        grid: child_grid,
                    });
                }

                if auth_sync && is_epoch_boundary(t, steps) {
                    let r_auth = pick_auth_region(&next_slots, max_vis, t, &used_auth_regions);
                    used_auth_regions.insert(r_auth);
                    let auth_key = region_keys[r_auth].clone();
                    let auth_path = region_paths[r_auth].clone();
                    let auth_mask = RegionMask::from_path(&auth_path);
                    let auth_node = make_region(
                        r_auth,
                        950 + (t as u64) * 30,
                        980 + (t as u64) * 20,
                        "authority",
                        "committed",
                        &format!("auth-t{t}"),
                    );
                    let auth_hash = auth_node
                        .hash_for(alg.as_ref())
                        .map_err(|e| e.to_string())?;
                    region_leaf_of_hash.insert(auth_hash, r_auth);
                    let auth_diff = FieldDiff::new(vec![FieldEdit::set(
                        auth_path,
                        FieldValue::Message(NodeRef::Hot(Arc::new(auth_node))),
                    )]);
                    auth_base_world = auth_base_world
                        .fork(&auth_diff)
                        .map_err(|e| e.to_string())?;
                    auth_base_grid.record_edit(r_auth, auth_hash, t, true);

                    let mut conflicts = 0usize;
                    let mut rebased = 0usize;
                    for (s, slot) in next_slots.iter_mut().enumerate() {
                        if !slot.alive {
                            continue;
                        }
                        let write_mask = bits_to_region_mask(&slot.touched_bits, &region_paths);
                        if !write_mask.is_disjoint(&auth_mask) {
                            slot.alive = false;
                            slot.leased_regions.clear();
                            conflicts += 1;
                            if let Some(nid) = step_node_indices[s] {
                                all_nodes[nid].status = "conflict";
                                all_nodes[nid].auth_region = Some(auth_key.clone());
                                all_nodes[nid].label = format!(
                                    "t={t} · Beam #{} PRUNED (conflict on {auth_key})",
                                    s + 1
                                );
                            }
                        } else {
                            let rebased_arc =
                                slot.arc.fork(&auth_diff).map_err(|e| e.to_string())?;
                            store.begin_step(t);
                            let r_roots = rebased_arc
                                .dehydrate_with(&[alg.as_ref()], &store)
                                .map_err(|e| e.to_string())?;
                            let r_root = *r_roots
                                .get(&alg.algorithm_id())
                                .ok_or_else(|| "rebased root missing".to_string())?;
                            let (r_nb, r_nbytes) = store.take_step_delta();
                            step_roots[t].push(r_root);

                            slot.arc = rebased_arc;
                            slot.root = r_root;
                            lease_upsert(&mut slot.leased_regions, r_auth, t);
                            rebased += 1;
                            if let Some(ref mut g) = slot.grid {
                                g.record_edit(r_auth, auth_hash, t, true);
                            }
                            if let Some(nid) = step_node_indices[s] {
                                all_nodes[nid].root = r_root;
                                all_nodes[nid].status = "rebased";
                                all_nodes[nid].auth_region = Some(auth_key.clone());
                                all_nodes[nid].new_blocks += r_nb;
                                all_nodes[nid].new_bytes += r_nbytes;
                                all_nodes[nid].grid = slot.grid.clone();
                                all_nodes[nid].label = format!(
                                    "t={t} · Beam #{} REBASED (disjoint from {auth_key}, score {})",
                                    s + 1,
                                    slot.score
                                );
                            }
                        }
                    }
                    step_conflict_pruned[t] = conflicts;
                    step_rebased[t] = rebased;
                    step_auth_region[t] = Some(auth_key.clone());
                    auth_events.push(AuthEventMeta {
                        step: t,
                        region: auth_key,
                        conflicts,
                        rebased,
                    });
                } else if t >= 2 && t < steps && cohort_size >= 4 {
                    let vis_prune_count = if max_vis >= 6 { 2 } else { 1 };
                    let mut vis_rank: Vec<usize> =
                        (0..max_vis).filter(|&s| next_slots[s].alive).collect();
                    vis_rank.sort_by(|&a, &b| {
                        next_slots[a]
                            .score
                            .cmp(&next_slots[b].score)
                            .then(a.cmp(&b))
                    });
                    let mut pruned_n = 0usize;
                    for &s in vis_rank.iter().take(vis_prune_count) {
                        next_slots[s].alive = false;
                        next_slots[s].leased_regions.clear();
                        pruned_n += 1;
                        if let Some(nid) = step_node_indices[s] {
                            all_nodes[nid].status = "pruned";
                            all_nodes[nid].label = format!(
                                "t={t} · Beam #{} pruned (low score {})",
                                s + 1,
                                next_slots[s].score
                            );
                        }
                    }
                    if cohort_size > max_vis {
                        let hidden_prune = ((cohort_size - max_vis) / 4).max(1);
                        let mut hid_rank: Vec<usize> = (max_vis..cohort_size)
                            .filter(|&s| next_slots[s].alive)
                            .collect();
                        hid_rank.sort_by(|&a, &b| {
                            next_slots[a]
                                .score
                                .cmp(&next_slots[b].score)
                                .then(a.cmp(&b))
                        });
                        for &s in hid_rank.iter().take(hidden_prune) {
                            next_slots[s].alive = false;
                            next_slots[s].leased_regions.clear();
                            pruned_n += 1;
                        }
                    }
                    step_score_pruned[t] = pruned_n;
                }

                let hot_now = sync_hydration_demand(
                    &mut hyd_demand,
                    &mut prev_lease_counts,
                    &mut t0_all_leased,
                    &next_slots,
                );
                step_dehydrated_count[t] = step_hot_flags[t - 1]
                    .iter()
                    .zip(hot_now.iter())
                    .filter(|&(&was, &now)| was && !now)
                    .count();
                step_hot_flags[t] = hot_now;

                for slot in &next_slots {
                    if slot.alive {
                        live_frontier_roots[t].push(slot.root);
                    }
                }
                slots = next_slots;
            }
        } else if pattern == "branching" {
            let log2_c = cohort_size.trailing_zeros() as usize;
            let max_vis_leaves = cohort_size.min(8);
            let leaf_stride = (cohort_size / max_vis_leaves).max(1);
            let vis_leaves: Vec<usize> = (0..max_vis_leaves).map(|i| i * leaf_stride).collect();

            let mut prev_slots: Vec<TimelineSlot> = vec![TimelineSlot {
                arc: base_world.clone(),
                node_id: Some(0),
                touched_bits: [0u64; 16],
                leased_regions: Vec::new(),
                score: 500,
                alive: true,
                root: base_root,
                grid: Some(RegionGrid::initial(&base_region_hashes)),
            }];
            let mut prev_groups = 1usize;

            for t in 1..=steps {
                let epoch_rollover = t > 1 && is_epoch_boundary(t - 1, steps);
                let exp = if log2_c == 0 {
                    0
                } else {
                    (t * log2_c).div_ceil(steps).min(log2_c)
                };
                let curr_groups = 1usize << exp;
                let fanout = curr_groups / prev_groups;
                let step_stride = (cohort_size / curr_groups).max(1);
                let vis_groups: HashSet<usize> =
                    vis_leaves.iter().map(|&leaf| leaf / step_stride).collect();
                let mut next_slots = Vec::with_capacity(curr_groups);
                let mut step_node_indices: Vec<Option<usize>> = vec![None; curr_groups];

                let alive_vis_parents: Vec<usize> = (0..prev_slots.len())
                    .filter(|&i| prev_slots[i].alive && prev_slots[i].node_id.is_some())
                    .collect();
                let alive_parents: Vec<usize> = (0..prev_slots.len())
                    .filter(|&i| prev_slots[i].alive)
                    .collect();

                for g in 0..curr_groups {
                    let is_vis = vis_groups.contains(&g);
                    let raw_parent = g / fanout;
                    let parent_g = if prev_slots[raw_parent].alive {
                        raw_parent
                    } else if is_vis && !alive_vis_parents.is_empty() {
                        alive_vis_parents[g % alive_vis_parents.len()]
                    } else if !alive_parents.is_empty() {
                        alive_parents[g % alive_parents.len()]
                    } else {
                        0
                    };
                    let parent = &prev_slots[parent_g];
                    let seed = splitmix64(((t as u64) << 20) ^ (g as u64) ^ 0x51A7);
                    let r1 = (seed as usize) % world_size;
                    let r2 = ((seed >> 16) as usize) % world_size;
                    let r2 = if r2 == r1 { (r1 + 1) % world_size } else { r2 };

                    let act = activities[(t + g) % activities.len()];
                    let n1 = make_domain_region(
                        r1,
                        &owners,
                        &activities,
                        (seed >> 32) as usize,
                        t + g,
                        seed >> 36,
                    );
                    let n2 = make_domain_region(
                        r2,
                        &owners,
                        &activities,
                        (seed >> 40) as usize,
                        (seed >> 44) as usize,
                        seed >> 48,
                    );
                    let h1 = n1.hash_for(alg.as_ref()).map_err(|e| e.to_string())?;
                    let h2 = n2.hash_for(alg.as_ref()).map_err(|e| e.to_string())?;
                    region_leaf_of_hash.insert(h1, r1);
                    region_leaf_of_hash.insert(h2, r2);
                    let branch_creator_id = g * step_stride;
                    record_creator(&parent.arc, r1, h1, branch_creator_id, t);
                    record_creator(&parent.arc, r2, h2, branch_creator_id, t);

                    let diff = FieldDiff::new(vec![
                        FieldEdit::set(
                            FieldPath::fields(&[2]),
                            FieldValue::Scalar(Scalar::Uint64(t as u64)),
                        ),
                        FieldEdit::set(
                            region_paths[r1].clone(),
                            FieldValue::Message(NodeRef::Hot(Arc::new(n1))),
                        ),
                        FieldEdit::set(
                            region_paths[r2].clone(),
                            FieldValue::Message(NodeRef::Hot(Arc::new(n2))),
                        ),
                    ]);
                    let child_arc = parent.arc.fork(&diff).map_err(|e| e.to_string())?;
                    store.begin_step(t);
                    let roots = child_arc
                        .dehydrate_with(&[alg.as_ref()], &store)
                        .map_err(|e| e.to_string())?;
                    let root = *roots
                        .get(&alg.algorithm_id())
                        .ok_or_else(|| "child root missing".to_string())?;
                    let (nb, nbytes) = store.take_step_delta();
                    step_roots[t].push(root);

                    let mut touched_bits = parent.touched_bits;
                    bit_set(&mut touched_bits, r1);
                    bit_set(&mut touched_bits, r2);

                    let mut leased_regions: Vec<(u16, u16)> = if epoch_rollover {
                        Vec::with_capacity(2)
                    } else if parent.alive {
                        parent
                            .leased_regions
                            .iter()
                            .copied()
                            .filter(|&(_, lt)| t.saturating_sub(lt as usize) < lease_ttl)
                            .collect()
                    } else {
                        Vec::with_capacity(2)
                    };
                    lease_upsert(&mut leased_regions, r1, t);
                    lease_upsert(&mut leased_regions, r2, t);

                    let mut child_grid = if is_vis { parent.grid.clone() } else { None };
                    if let Some(ref mut gr) = child_grid {
                        gr.record_edit(r1, h1, t, false);
                        gr.record_edit(r2, h2, t, false);
                    }

                    let pushed_id = if is_vis {
                        let node_id = all_nodes.len();
                        all_nodes.push(SimNodeMeta {
                            id: node_id,
                            parent_id: parent.node_id,
                            step: t,
                            lane: g,
                            root,
                            status: "active",
                            score: 0,
                            auth_region: None,
                            label: format!("t={t} · Branch #{}: r{r1:03}, r{r2:03} ({act})", g + 1),
                            new_blocks: nb,
                            new_bytes: nbytes,
                            grid: child_grid.clone(),
                        });
                        step_node_indices[g] = Some(node_id);
                        Some(node_id)
                    } else {
                        None
                    };
                    next_slots.push(TimelineSlot {
                        arc: child_arc,
                        node_id: pushed_id,
                        touched_bits,
                        leased_regions,
                        score: 0,
                        alive: true,
                        root,
                        grid: child_grid,
                    });
                }

                if auth_sync && is_epoch_boundary(t, steps) {
                    let r_auth =
                        pick_auth_region(&next_slots, next_slots.len(), t, &used_auth_regions);
                    used_auth_regions.insert(r_auth);
                    let auth_key = region_keys[r_auth].clone();
                    let auth_path = region_paths[r_auth].clone();
                    let auth_mask = RegionMask::from_path(&auth_path);
                    let auth_node = make_region(
                        r_auth,
                        950 + (t as u64) * 30,
                        980 + (t as u64) * 20,
                        "authority",
                        "committed",
                        &format!("auth-t{t}"),
                    );
                    let auth_hash = auth_node
                        .hash_for(alg.as_ref())
                        .map_err(|e| e.to_string())?;
                    region_leaf_of_hash.insert(auth_hash, r_auth);
                    let auth_diff = FieldDiff::new(vec![FieldEdit::set(
                        auth_path,
                        FieldValue::Message(NodeRef::Hot(Arc::new(auth_node))),
                    )]);
                    let mut conflicts = 0usize;
                    let mut rebased = 0usize;
                    for (g, slot) in next_slots.iter_mut().enumerate() {
                        let write_mask = bits_to_region_mask(&slot.touched_bits, &region_paths);
                        if !write_mask.is_disjoint(&auth_mask) {
                            slot.alive = false;
                            slot.leased_regions.clear();
                            conflicts += 1;
                            if let Some(nid) = step_node_indices[g] {
                                all_nodes[nid].status = "conflict";
                                all_nodes[nid].auth_region = Some(auth_key.clone());
                                all_nodes[nid].label = format!(
                                    "t={t} · Branch #{} PRUNED (conflict on {auth_key})",
                                    g + 1
                                );
                            }
                        } else {
                            let rebased_arc =
                                slot.arc.fork(&auth_diff).map_err(|e| e.to_string())?;
                            store.begin_step(t);
                            let r_roots = rebased_arc
                                .dehydrate_with(&[alg.as_ref()], &store)
                                .map_err(|e| e.to_string())?;
                            let r_root = *r_roots
                                .get(&alg.algorithm_id())
                                .ok_or_else(|| "branch rebased root missing".to_string())?;
                            let (r_nb, r_nbytes) = store.take_step_delta();
                            step_roots[t].push(r_root);
                            slot.arc = rebased_arc;
                            slot.root = r_root;
                            lease_upsert(&mut slot.leased_regions, r_auth, t);
                            rebased += 1;
                            if let Some(ref mut gr) = slot.grid {
                                gr.record_edit(r_auth, auth_hash, t, true);
                            }
                            if let Some(nid) = step_node_indices[g] {
                                all_nodes[nid].root = r_root;
                                all_nodes[nid].status = "rebased";
                                all_nodes[nid].auth_region = Some(auth_key.clone());
                                all_nodes[nid].new_blocks += r_nb;
                                all_nodes[nid].new_bytes += r_nbytes;
                                all_nodes[nid].grid = slot.grid.clone();
                                all_nodes[nid].label = format!(
                                    "t={t} · Branch #{} REBASED (disjoint from {auth_key})",
                                    g + 1
                                );
                            }
                        }
                    }
                    step_conflict_pruned[t] = conflicts;
                    step_rebased[t] = rebased;
                    step_auth_region[t] = Some(auth_key.clone());
                    auth_events.push(AuthEventMeta {
                        step: t,
                        region: auth_key,
                        conflicts,
                        rebased,
                    });
                }

                let hot_now = sync_hydration_demand(
                    &mut hyd_demand,
                    &mut prev_lease_counts,
                    &mut t0_all_leased,
                    &next_slots,
                );
                step_dehydrated_count[t] = step_hot_flags[t - 1]
                    .iter()
                    .zip(hot_now.iter())
                    .filter(|&(&was, &now)| was && !now)
                    .count();
                step_hot_flags[t] = hot_now;

                for slot in &next_slots {
                    if slot.alive {
                        live_frontier_roots[t].push(slot.root);
                    }
                }
                prev_slots = next_slots;
                prev_groups = curr_groups;
            }
        } else {
            let max_vis_lanes = cohort_size.min(6);
            let vis_lanes: Vec<usize> = if max_vis_lanes == 1 {
                vec![0]
            } else {
                (0..max_vis_lanes)
                    .map(|i| (i * (cohort_size - 1)) / (max_vis_lanes - 1))
                    .collect()
            };
            let vis_set: HashSet<usize> = vis_lanes.iter().copied().collect();
            let mut curr_slots: Vec<TimelineSlot> = (0..cohort_size)
                .map(|c| {
                    let is_vis = vis_set.contains(&c);
                    TimelineSlot {
                        arc: base_world.clone(),
                        node_id: if is_vis { Some(0) } else { None },
                        touched_bits: [0u64; 16],
                        leased_regions: Vec::new(),
                        score: 0,
                        alive: true,
                        root: base_root,
                        grid: if is_vis {
                            Some(RegionGrid::initial(&base_region_hashes))
                        } else {
                            None
                        },
                    }
                })
                .collect();

            for t in 1..=steps {
                let epoch_rollover = t > 1 && is_epoch_boundary(t - 1, steps);
                let prev_slots = std::mem::take(&mut curr_slots);
                let vis_alive: Vec<usize> = vis_lanes
                    .iter()
                    .copied()
                    .filter(|&c| prev_slots[c].alive)
                    .collect();
                let all_alive: Vec<usize> =
                    (0..cohort_size).filter(|&c| prev_slots[c].alive).collect();
                let mut next_slots = Vec::with_capacity(cohort_size);
                let mut step_node_indices: Vec<Option<usize>> = vec![None; cohort_size];

                for c in 0..cohort_size {
                    let is_vis = vis_set.contains(&c);
                    let parent = if prev_slots[c].alive {
                        &prev_slots[c]
                    } else if is_vis && !vis_alive.is_empty() {
                        &prev_slots[vis_alive[c % vis_alive.len()]]
                    } else if !all_alive.is_empty() {
                        &prev_slots[all_alive[c % all_alive.len()]]
                    } else {
                        &prev_slots[c]
                    };

                    let (r1, n1, r2, n2, desc) = match pattern {
                        "localized" => {
                            let anchor = (c * 5) % world_size;
                            let a = (anchor + (t - 1)) % world_size;
                            let b = (anchor + t) % world_size;
                            (
                                a,
                                make_domain_region(a, &owners, &activities, c, t + c, t as u64),
                                b,
                                make_domain_region(b, &owners, &activities, c, t + c + 1, t as u64),
                                format!("t={t} · T#{}: frontier r{a:03}–r{b:03}", c + 1),
                            )
                        }
                        "convergent" => {
                            let a = (c * 3 + t) % world_size;
                            let shared_r = (t * 5 + (c % 2)) % world_size;
                            let shared_r = if shared_r == a {
                                (a + 1) % world_size
                            } else {
                                shared_r
                            };
                            (
                                a,
                                make_domain_region(a, &owners, &activities, c, t + c, t as u64),
                                shared_r,
                                make_region(
                                    shared_r,
                                    800 + (t as u64) * 25,
                                    900 + (t as u64) * 20,
                                    "accord",
                                    "fortify",
                                    &format!("converged-t{t}"),
                                ),
                                format!("t={t} · T#{}: r{a:03} + shared r{shared_r:03}", c + 1),
                            )
                        }
                        _ => {
                            let s1 = splitmix64(((c as u64) << 16) ^ (t as u64) ^ 0xA11C_E001);
                            let a = (s1 as usize) % world_size;
                            let b_raw = ((s1 >> 17) as usize) % world_size;
                            let b = if b_raw == a {
                                (a + 1) % world_size
                            } else {
                                b_raw
                            };
                            (
                                a,
                                make_domain_region(
                                    a,
                                    &owners,
                                    &activities,
                                    (s1 >> 26) as usize,
                                    (s1 >> 34) as usize,
                                    s1 >> 40,
                                ),
                                b,
                                make_domain_region(
                                    b,
                                    &owners,
                                    &activities,
                                    (s1 >> 44) as usize,
                                    (s1 >> 48) as usize,
                                    s1 >> 52,
                                ),
                                format!("t={t} · T#{}: random r{a:03}, r{b:03}", c + 1),
                            )
                        }
                    };

                    let h1 = n1.hash_for(alg.as_ref()).map_err(|e| e.to_string())?;
                    let h2 = n2.hash_for(alg.as_ref()).map_err(|e| e.to_string())?;
                    region_leaf_of_hash.insert(h1, r1);
                    region_leaf_of_hash.insert(h2, r2);
                    record_creator(&parent.arc, r1, h1, c, t);
                    record_creator(&parent.arc, r2, h2, c, t);

                    let diff = FieldDiff::new(vec![
                        FieldEdit::set(
                            FieldPath::fields(&[2]),
                            FieldValue::Scalar(Scalar::Uint64(t as u64)),
                        ),
                        FieldEdit::set(
                            region_paths[r1].clone(),
                            FieldValue::Message(NodeRef::Hot(Arc::new(n1))),
                        ),
                        FieldEdit::set(
                            region_paths[r2].clone(),
                            FieldValue::Message(NodeRef::Hot(Arc::new(n2))),
                        ),
                    ]);
                    let child_arc = parent.arc.fork(&diff).map_err(|e| e.to_string())?;
                    store.begin_step(t);
                    let roots = child_arc
                        .dehydrate_with(&[alg.as_ref()], &store)
                        .map_err(|e| e.to_string())?;
                    let root = *roots
                        .get(&alg.algorithm_id())
                        .ok_or_else(|| "step root missing".to_string())?;
                    let (nb, nbytes) = store.take_step_delta();
                    step_roots[t].push(root);

                    let mut touched_bits = parent.touched_bits;
                    bit_set(&mut touched_bits, r1);
                    bit_set(&mut touched_bits, r2);

                    let mut leased_regions: Vec<(u16, u16)> = if epoch_rollover {
                        Vec::with_capacity(2)
                    } else if parent.alive {
                        parent
                            .leased_regions
                            .iter()
                            .copied()
                            .filter(|&(_, lt)| t.saturating_sub(lt as usize) < lease_ttl)
                            .collect()
                    } else {
                        Vec::with_capacity(2)
                    };
                    lease_upsert(&mut leased_regions, r1, t);
                    lease_upsert(&mut leased_regions, r2, t);

                    let mut child_grid = if is_vis { parent.grid.clone() } else { None };
                    if let Some(ref mut gr) = child_grid {
                        gr.record_edit(r1, h1, t, false);
                        gr.record_edit(r2, h2, t, false);
                    }

                    let pushed_id = if is_vis {
                        let node_id = all_nodes.len();
                        all_nodes.push(SimNodeMeta {
                            id: node_id,
                            parent_id: parent.node_id,
                            step: t,
                            lane: c,
                            root,
                            status: "active",
                            score: 0,
                            auth_region: None,
                            label: desc,
                            new_blocks: nb,
                            new_bytes: nbytes,
                            grid: child_grid.clone(),
                        });
                        step_node_indices[c] = Some(node_id);
                        Some(node_id)
                    } else {
                        None
                    };
                    next_slots.push(TimelineSlot {
                        arc: child_arc,
                        node_id: pushed_id,
                        touched_bits,
                        leased_regions,
                        score: 0,
                        alive: true,
                        root,
                        grid: child_grid,
                    });
                }

                if auth_sync && is_epoch_boundary(t, steps) {
                    let r_auth =
                        pick_auth_region(&next_slots, next_slots.len(), t, &used_auth_regions);
                    used_auth_regions.insert(r_auth);
                    let auth_key = region_keys[r_auth].clone();
                    let auth_path = region_paths[r_auth].clone();
                    let auth_mask = RegionMask::from_path(&auth_path);
                    let auth_node = make_region(
                        r_auth,
                        950 + (t as u64) * 30,
                        980 + (t as u64) * 20,
                        "authority",
                        "committed",
                        &format!("auth-t{t}"),
                    );
                    let auth_hash = auth_node
                        .hash_for(alg.as_ref())
                        .map_err(|e| e.to_string())?;
                    region_leaf_of_hash.insert(auth_hash, r_auth);
                    let auth_diff = FieldDiff::new(vec![FieldEdit::set(
                        auth_path,
                        FieldValue::Message(NodeRef::Hot(Arc::new(auth_node))),
                    )]);
                    let mut conflicts = 0usize;
                    let mut rebased = 0usize;
                    for (c, slot) in next_slots.iter_mut().enumerate() {
                        let write_mask = bits_to_region_mask(&slot.touched_bits, &region_paths);
                        if !write_mask.is_disjoint(&auth_mask) {
                            slot.alive = false;
                            slot.leased_regions.clear();
                            conflicts += 1;
                            if let Some(nid) = step_node_indices[c] {
                                all_nodes[nid].status = "conflict";
                                all_nodes[nid].auth_region = Some(auth_key.clone());
                                all_nodes[nid].label =
                                    format!("t={t} · T#{} PRUNED (conflict on {auth_key})", c + 1);
                            }
                        } else {
                            let rebased_arc =
                                slot.arc.fork(&auth_diff).map_err(|e| e.to_string())?;
                            store.begin_step(t);
                            let r_roots = rebased_arc
                                .dehydrate_with(&[alg.as_ref()], &store)
                                .map_err(|e| e.to_string())?;
                            let r_root = *r_roots
                                .get(&alg.algorithm_id())
                                .ok_or_else(|| "timeline rebased root missing".to_string())?;
                            let (r_nb, r_nbytes) = store.take_step_delta();
                            step_roots[t].push(r_root);
                            slot.arc = rebased_arc;
                            slot.root = r_root;
                            lease_upsert(&mut slot.leased_regions, r_auth, t);
                            rebased += 1;
                            if let Some(ref mut gr) = slot.grid {
                                gr.record_edit(r_auth, auth_hash, t, true);
                            }
                            if let Some(nid) = step_node_indices[c] {
                                all_nodes[nid].root = r_root;
                                all_nodes[nid].status = "rebased";
                                all_nodes[nid].auth_region = Some(auth_key.clone());
                                all_nodes[nid].new_blocks += r_nb;
                                all_nodes[nid].new_bytes += r_nbytes;
                                all_nodes[nid].grid = slot.grid.clone();
                                all_nodes[nid].label = format!(
                                    "t={t} · T#{} REBASED (disjoint from {auth_key})",
                                    c + 1
                                );
                            }
                        }
                    }
                    step_conflict_pruned[t] = conflicts;
                    step_rebased[t] = rebased;
                    step_auth_region[t] = Some(auth_key.clone());
                    auth_events.push(AuthEventMeta {
                        step: t,
                        region: auth_key,
                        conflicts,
                        rebased,
                    });
                }

                let hot_now = sync_hydration_demand(
                    &mut hyd_demand,
                    &mut prev_lease_counts,
                    &mut t0_all_leased,
                    &next_slots,
                );
                step_dehydrated_count[t] = step_hot_flags[t - 1]
                    .iter()
                    .zip(hot_now.iter())
                    .filter(|&(&was, &now)| was && !now)
                    .count();
                step_hot_flags[t] = hot_now;

                for slot in &next_slots {
                    if slot.alive {
                        live_frontier_roots[t].push(slot.root);
                    }
                }
                curr_slots = next_slots;
            }
        }

        debug_assert!(
            region_paths
                .iter()
                .enumerate()
                .all(|(r, p)| hyd_demand.count_at(p) == prev_lease_counts[r]),
            "HydrationDemand refcounts must match active beam leases exactly"
        );

        // Exact O(V + E) total shared-refcount + live-frontier pass across all steps t = 0..=steps!
        let (idx_of, entries) = store.into_parts();
        let v = entries.len();
        let mut block_len: Vec<usize> = Vec::with_capacity(v);
        let mut block_step: Vec<usize> = Vec::with_capacity(v);
        let mut node_is_region_leaf: Vec<Option<usize>> = Vec::with_capacity(v);
        let mut blocks_at_step: Vec<Vec<usize>> = vec![Vec::new(); steps + 1];
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); v];
        let mut kids_scratch = Vec::new();
        for (i, (h, bytes, st)) in entries.iter().enumerate() {
            block_len.push(bytes.len());
            block_step.push(*st);
            node_is_region_leaf.push(region_leaf_of_hash.get(h).copied());
            if *st <= steps {
                blocks_at_step[*st].push(i);
            }
            kids_scratch.clear();
            extract_protoarc_children(*h, bytes, &mut kids_scratch);
            let child_vec = &mut children[i];
            child_vec.reserve(kids_scratch.len());
            for &ch in &kids_scratch {
                if let Some(&ci) = idx_of.get(&ch) {
                    child_vec.push(ci);
                }
            }
        }
        drop(entries);

        let mut dedup_at_step: Vec<usize> = vec![0; steps + 1];
        for &ds in region_dedup_step.values() {
            if ds <= steps {
                dedup_at_step[ds] += 1;
            }
        }

        struct StepMetrics {
            step: usize,
            epoch: usize,
            retained_snapshots: usize,
            flat_total_bytes: usize,
            protoarc_total_bytes: usize,
            live_frontier_bytes: usize,
            hot_ram_bytes: usize,
            cold_cas_only_bytes: usize,
            pruned_reclaimable_bytes: usize,
            hot_regions: usize,
            cold_regions: usize,
            dehydrated_regions_cum: usize,
            hot_grid: String,
            savings_bps: u64,
            unique_blocks: usize,
            base_blocks: usize,
            base_bytes: usize,
            post_t0_shared_blocks: usize,
            post_t0_shared_bytes: usize,
            post_t0_shared_pct: usize,
            unique_leaf_blocks: usize,
            unique_leaf_bytes: usize,
            cross_timeline_dedup_blocks: usize,
            live_beams: usize,
            score_pruned_cum: usize,
            conflict_pruned_cum: usize,
            rebased_cum: usize,
            auth_region: Option<String>,
        }

        // Each node in the DAG is visited at most twice across all steps combined (0->1 and 1->2),
        // giving strict O(V + E) total work instead of O(steps * V).
        let mut cum_refs: Vec<u8> = vec![0; v];
        let mut last_root_seen: Vec<u32> = vec![0; v];
        let mut global_root_id: u32 = 0;
        let mut visited_gen: Vec<u32> = vec![0; v];
        let mut hot_walk_gen: Vec<u32> = vec![0; v];
        let mut subtree_has_hot: Vec<bool> = vec![false; v];
        let mut post_stack: Vec<(usize, bool)> = Vec::new();
        let mut dfs_stack: Vec<usize> = Vec::new();
        let mut cum_snapshots = 0usize;
        let mut unique_blocks_t = 0usize;
        let mut base_blocks_t = 0usize;
        let mut base_bytes_t = 0usize;
        let mut post_t0_shared_blocks_t = 0usize;
        let mut post_t0_shared_bytes_t = 0usize;
        let mut unique_leaf_blocks_t = 0usize;
        let mut unique_leaf_bytes_t = 0usize;
        let mut dedup_cum = 0usize;
        let mut score_pruned_cum = 0usize;
        let mut conflict_pruned_cum = 0usize;
        let mut rebased_cum = 0usize;
        let mut dehydrated_cum = 0usize;
        let mut step_metrics: Vec<StepMetrics> = Vec::with_capacity(steps + 1);

        for (t, roots_t) in step_roots.iter().enumerate() {
            for &bi in &blocks_at_step[t] {
                unique_blocks_t += 1;
                if t == 0 {
                    base_blocks_t += 1;
                    base_bytes_t += block_len[bi];
                } else {
                    unique_leaf_blocks_t += 1;
                    unique_leaf_bytes_t += block_len[bi];
                }
            }

            for &r in roots_t {
                cum_snapshots += 1;
                global_root_id += 1;
                if let Some(&ri) = idx_of.get(&r)
                    && cum_refs[ri] < 2
                    && last_root_seen[ri] != global_root_id
                {
                    last_root_seen[ri] = global_root_id;
                    dfs_stack.clear();
                    dfs_stack.push(ri);
                    while let Some(u) = dfs_stack.pop() {
                        let prev = cum_refs[u];
                        let next = prev + 1;
                        cum_refs[u] = next;
                        if block_step[u] > 0 && prev == 1 {
                            unique_leaf_blocks_t -= 1;
                            unique_leaf_bytes_t -= block_len[u];
                            post_t0_shared_blocks_t += 1;
                            post_t0_shared_bytes_t += block_len[u];
                        }
                        for &ch in &children[u] {
                            if cum_refs[ch] < 2 && last_root_seen[ch] != global_root_id {
                                last_root_seen[ch] = global_root_id;
                                dfs_stack.push(ch);
                            }
                        }
                    }
                }
            }

            let hot_flags_t = &step_hot_flags[t];
            let gen_stamp = (t + 1) as u32;
            let mut live_frontier_bytes = 0usize;
            let mut hot_ram_bytes = 0usize;
            post_stack.clear();
            for &r in &live_frontier_roots[t] {
                if let Some(&ri) = idx_of.get(&r)
                    && visited_gen[ri] != gen_stamp
                {
                    visited_gen[ri] = gen_stamp;
                    post_stack.push((ri, false));
                }
            }
            while let Some((u, expanded)) = post_stack.pop() {
                if expanded {
                    live_frontier_bytes += block_len[u];
                    subtree_has_hot[u] = if let Some(r_idx) = node_is_region_leaf[u] {
                        hot_flags_t.get(r_idx).copied().unwrap_or(false)
                    } else {
                        children[u].iter().any(|&ch| subtree_has_hot[ch])
                    };
                } else {
                    post_stack.push((u, true));
                    for &ch in &children[u] {
                        if visited_gen[ch] != gen_stamp {
                            visited_gen[ch] = gen_stamp;
                            post_stack.push((ch, false));
                        }
                    }
                }
            }

            // Faithful subtree-level `dehydrate_region` RAM footprint: any subtree (leaf OR whole
            // Radix-16 interior bucket) with zero hot descendants collapses to one 32-byte ColdRef.
            dfs_stack.clear();
            for &r in &live_frontier_roots[t] {
                if let Some(&ri) = idx_of.get(&r)
                    && hot_walk_gen[ri] != gen_stamp
                {
                    hot_walk_gen[ri] = gen_stamp;
                    dfs_stack.push(ri);
                }
            }
            while let Some(u) = dfs_stack.pop() {
                if subtree_has_hot[u] {
                    hot_ram_bytes += block_len[u];
                    for &ch in &children[u] {
                        if hot_walk_gen[ch] != gen_stamp {
                            hot_walk_gen[ch] = gen_stamp;
                            dfs_stack.push(ch);
                        }
                    }
                } else {
                    hot_ram_bytes += 32.min(block_len[u]);
                }
            }

            let hot_regions_t = hot_flags_t.iter().filter(|&&b| b).count();
            let cold_regions_t = world_size.saturating_sub(hot_regions_t);
            let mut hot_grid_t = String::with_capacity(world_size);
            for &is_hot in hot_flags_t {
                hot_grid_t.push(if is_hot { '1' } else { '0' });
            }

            dedup_cum += dedup_at_step[t];
            score_pruned_cum += step_score_pruned[t];
            conflict_pruned_cum += step_conflict_pruned[t];
            rebased_cum += step_rebased[t];
            dehydrated_cum += step_dehydrated_count[t];

            let flat_total_t = flat_wire_one * cum_snapshots;
            let protoarc_total_t = base_bytes_t + post_t0_shared_bytes_t + unique_leaf_bytes_t;
            let hot_ram_clamped = hot_ram_bytes.min(live_frontier_bytes);
            let cold_cas_only_bytes = protoarc_total_t.saturating_sub(hot_ram_clamped);
            let pruned_reclaimable_bytes = protoarc_total_t.saturating_sub(live_frontier_bytes);
            let post_t0_total_t = post_t0_shared_blocks_t + unique_leaf_blocks_t;
            let post_t0_shared_pct_t = (post_t0_shared_blocks_t * 100)
                .checked_div(post_t0_total_t)
                .unwrap_or(0);
            let savings_bps_t = if flat_total_t > protoarc_total_t && flat_total_t > 0 {
                ((flat_total_t - protoarc_total_t) as u128 * 10_000 / flat_total_t as u128) as u64
            } else {
                0
            };

            step_metrics.push(StepMetrics {
                step: t,
                epoch: step_epoch[t],
                retained_snapshots: cum_snapshots,
                flat_total_bytes: flat_total_t,
                protoarc_total_bytes: protoarc_total_t,
                live_frontier_bytes,
                hot_ram_bytes: hot_ram_clamped,
                cold_cas_only_bytes,
                pruned_reclaimable_bytes,
                hot_regions: hot_regions_t,
                cold_regions: cold_regions_t,
                dehydrated_regions_cum: dehydrated_cum,
                hot_grid: hot_grid_t,
                savings_bps: savings_bps_t,
                unique_blocks: unique_blocks_t,
                base_blocks: base_blocks_t,
                base_bytes: base_bytes_t,
                post_t0_shared_blocks: post_t0_shared_blocks_t,
                post_t0_shared_bytes: post_t0_shared_bytes_t,
                post_t0_shared_pct: post_t0_shared_pct_t,
                unique_leaf_blocks: unique_leaf_blocks_t,
                unique_leaf_bytes: unique_leaf_bytes_t,
                cross_timeline_dedup_blocks: dedup_cum,
                live_beams: live_frontier_roots[t].len(),
                score_pruned_cum,
                conflict_pruned_cum,
                rebased_cum,
                auth_region: step_auth_region[t].clone(),
            });
        }

        let final_m = step_metrics.last().expect("step_metrics non-empty");
        let step_stats_json: Vec<JsonValue> = step_metrics
            .iter()
            .map(|m| {
                json_obj(vec![
                    ("step", ju64(m.step as u64)),
                    ("epoch", ju64(m.epoch as u64)),
                    ("retained_snapshots", ju64(m.retained_snapshots as u64)),
                    ("flat_total_bytes", ju64(m.flat_total_bytes as u64)),
                    ("protoarc_total_bytes", ju64(m.protoarc_total_bytes as u64)),
                    ("live_frontier_bytes", ju64(m.live_frontier_bytes as u64)),
                    ("hot_ram_bytes", ju64(m.hot_ram_bytes as u64)),
                    ("cold_cas_only_bytes", ju64(m.cold_cas_only_bytes as u64)),
                    (
                        "pruned_reclaimable_bytes",
                        ju64(m.pruned_reclaimable_bytes as u64),
                    ),
                    ("hot_regions", ju64(m.hot_regions as u64)),
                    ("cold_regions", ju64(m.cold_regions as u64)),
                    (
                        "dehydrated_regions_cum",
                        ju64(m.dehydrated_regions_cum as u64),
                    ),
                    ("hot_grid", jstr(m.hot_grid.clone())),
                    ("savings_bps", ju64(m.savings_bps)),
                    ("unique_blocks", ju64(m.unique_blocks as u64)),
                    ("base_blocks", ju64(m.base_blocks as u64)),
                    ("base_bytes", ju64(m.base_bytes as u64)),
                    (
                        "post_t0_shared_blocks",
                        ju64(m.post_t0_shared_blocks as u64),
                    ),
                    ("post_t0_shared_bytes", ju64(m.post_t0_shared_bytes as u64)),
                    ("post_t0_shared_pct", ju64(m.post_t0_shared_pct as u64)),
                    ("unique_leaf_blocks", ju64(m.unique_leaf_blocks as u64)),
                    ("unique_leaf_bytes", ju64(m.unique_leaf_bytes as u64)),
                    (
                        "cross_timeline_dedup_blocks",
                        ju64(m.cross_timeline_dedup_blocks as u64),
                    ),
                    ("live_beams", ju64(m.live_beams as u64)),
                    ("score_pruned_cum", ju64(m.score_pruned_cum as u64)),
                    ("conflict_pruned_cum", ju64(m.conflict_pruned_cum as u64)),
                    ("rebased_cum", ju64(m.rebased_cum as u64)),
                    (
                        "auth_region",
                        m.auth_region
                            .as_ref()
                            .map(|s| jstr(s.clone()))
                            .unwrap_or(JsonValue::Null),
                    ),
                ])
            })
            .collect();

        let epochs_json: Vec<JsonValue> = epoch_ranges
            .iter()
            .enumerate()
            .map(|(idx, &(s0, s1))| {
                let mut snaps = 0usize;
                let mut pruned = 0usize;
                let mut rebased = 0usize;
                let mut auth_regs = Vec::new();
                for s in s0..=s1 {
                    snaps += step_roots[s].len();
                    pruned += step_score_pruned[s] + step_conflict_pruned[s];
                    rebased += step_rebased[s];
                    if let Some(ref ar) = step_auth_region[s] {
                        auth_regs.push(jstr(ar.clone()));
                    }
                }
                let prev_bytes = step_metrics[s0 - 1].protoarc_total_bytes;
                let end_bytes = step_metrics[s1].protoarc_total_bytes;
                json_obj(vec![
                    ("id", ju64((idx + 1) as u64)),
                    ("start_step", ju64(s0 as u64)),
                    ("end_step", ju64(s1 as u64)),
                    ("snapshots", ju64(snaps as u64)),
                    ("pruned", ju64(pruned as u64)),
                    ("rebased", ju64(rebased as u64)),
                    ("auth_regions", JsonValue::Array(auth_regs)),
                    (
                        "new_bytes",
                        ju64(end_bytes.saturating_sub(prev_bytes) as u64),
                    ),
                    ("end_hot_regions", ju64(step_metrics[s1].hot_regions as u64)),
                    ("end_live_beams", ju64(step_metrics[s1].live_beams as u64)),
                ])
            })
            .collect();

        let auth_events_json: Vec<JsonValue> = auth_events
            .iter()
            .map(|e| {
                json_obj(vec![
                    ("step", ju64(e.step as u64)),
                    ("region", jstr(e.region.clone())),
                    ("conflicts", ju64(e.conflicts as u64)),
                    ("rebased", ju64(e.rebased as u64)),
                ])
            })
            .collect();

        // Serialize clickable visual rollout nodes with exact causal per-region provenance grids.
        let mut node_json = Vec::with_capacity(all_nodes.len());
        let valid_ids: HashSet<usize> = all_nodes.iter().map(|n| n.id).collect();
        for n in &all_nodes {
            let mut n_t0 = 0u64;
            let mut n_shared_mut = 0u64;
            let mut n_dedup = 0u64;
            let mut n_auth = 0u64;
            let mut n_new = 0u64;
            let mut grid_str = String::with_capacity(world_size);

            if let Some(ref g) = n.grid {
                for r in 0..world_size {
                    let rh = g.hashes[r];
                    let rs = g.steps[r] as usize;
                    let code = if g.auth_flags[r] {
                        n_auth += 1;
                        '4'
                    } else if rh == base_region_hashes[r] {
                        n_t0 += 1;
                        '0'
                    } else if region_dedup_step.get(&rh).is_some_and(|&ds| ds <= n.step) {
                        n_dedup += 1;
                        '2'
                    } else if rs == n.step {
                        n_new += 1;
                        '3'
                    } else {
                        n_shared_mut += 1;
                        '1'
                    };
                    grid_str.push(code);
                }
            }

            let pid = n
                .parent_id
                .filter(|p| valid_ids.contains(p))
                .map(|p| ju64(p as u64))
                .unwrap_or(JsonValue::Null);
            node_json.push(json_obj(vec![
                ("id", ju64(n.id as u64)),
                ("parent_id", pid),
                ("step", ju64(n.step as u64)),
                ("epoch", ju64(step_epoch[n.step] as u64)),
                ("lane", ju64(n.lane as u64)),
                ("status", jstr(n.status)),
                ("score", ju64(n.score)),
                (
                    "auth_region",
                    n.auth_region
                        .as_ref()
                        .map(|s| jstr(s.clone()))
                        .unwrap_or(JsonValue::Null),
                ),
                ("root_short", jstr(short_hash(n.root))),
                ("label", jstr(n.label.clone())),
                ("new_blocks", ju64(n.new_blocks as u64)),
                ("new_bytes", ju64(n.new_bytes as u64)),
                ("n_t0", ju64(n_t0)),
                ("n_shared_mut", ju64(n_shared_mut)),
                ("n_dedup", ju64(n_dedup)),
                ("n_auth", ju64(n_auth)),
                ("n_new", ju64(n_new)),
                ("grid", jstr(grid_str)),
            ]));
        }

        Ok(json_obj(vec![
            ("algorithm", jstr(alg.algorithm_id().to_string())),
            ("pattern", jstr(pattern)),
            ("auth_sync", jbool(auth_sync)),
            ("world_size", ju64(world_size as u64)),
            ("cohort_size", ju64(cohort_size as u64)),
            ("steps", ju64(steps as u64)),
            (
                "retained_snapshots",
                ju64(final_m.retained_snapshots as u64),
            ),
            ("flat_wire_one", ju64(flat_wire_one as u64)),
            ("flat_total_bytes", ju64(final_m.flat_total_bytes as u64)),
            (
                "protoarc_total_bytes",
                ju64(final_m.protoarc_total_bytes as u64),
            ),
            (
                "live_frontier_bytes",
                ju64(final_m.live_frontier_bytes as u64),
            ),
            ("hot_ram_bytes", ju64(final_m.hot_ram_bytes as u64)),
            (
                "cold_cas_only_bytes",
                ju64(final_m.cold_cas_only_bytes as u64),
            ),
            ("hot_regions", ju64(final_m.hot_regions as u64)),
            ("cold_regions", ju64(final_m.cold_regions as u64)),
            (
                "dehydrated_regions_cum",
                ju64(final_m.dehydrated_regions_cum as u64),
            ),
            (
                "pruned_reclaimable_bytes",
                ju64(final_m.pruned_reclaimable_bytes as u64),
            ),
            ("savings_bps", ju64(final_m.savings_bps)),
            ("unique_blocks", ju64(final_m.unique_blocks as u64)),
            ("base_blocks", ju64(final_m.base_blocks as u64)),
            ("base_bytes", ju64(final_m.base_bytes as u64)),
            (
                "post_t0_shared_blocks",
                ju64(final_m.post_t0_shared_blocks as u64),
            ),
            (
                "post_t0_shared_bytes",
                ju64(final_m.post_t0_shared_bytes as u64),
            ),
            (
                "post_t0_shared_pct",
                ju64(final_m.post_t0_shared_pct as u64),
            ),
            (
                "unique_leaf_blocks",
                ju64(final_m.unique_leaf_blocks as u64),
            ),
            ("unique_leaf_bytes", ju64(final_m.unique_leaf_bytes as u64)),
            (
                "cross_timeline_dedup_blocks",
                ju64(final_m.cross_timeline_dedup_blocks as u64),
            ),
            ("live_beams", ju64(final_m.live_beams as u64)),
            ("score_pruned_cum", ju64(final_m.score_pruned_cum as u64)),
            (
                "conflict_pruned_cum",
                ju64(final_m.conflict_pruned_cum as u64),
            ),
            ("rebased_cum", ju64(final_m.rebased_cum as u64)),
            ("epochs", JsonValue::Array(epochs_json)),
            ("auth_events", JsonValue::Array(auth_events_json)),
            ("step_stats", JsonValue::Array(step_stats_json)),
            ("nodes", JsonValue::Array(node_json)),
        ]))
    }

    // -----------------------------------------------------------------------
    // Step 1: Real Schema Inspection (`DescriptorPool`, `UseClassSieve`, JSON Schema)
    // -----------------------------------------------------------------------
    fn op_schema_inspect(&self, req: &JsonValue) -> Result<JsonValue, String> {
        let pool = shared_pool();
        let sieve = shared_sieve();
        let desc = pool
            .message_by_name(WORLD_MESSAGE)
            .ok_or_else(|| "WorldState missing from FDS".to_string())?;

        let view = get_str(req, "plane", "all");
        let mut opts = JsonSchemaOptions::default().inline_refs(true);
        let active_classes: Vec<&str> = match view {
            "public" => vec!["public"],
            "team" => vec!["public", "team_intel"],
            _ => vec!["public", "team_intel", "referee_enclave"],
        };
        if view != "all" {
            let mask = sieve
                .mask_for_classes(&active_classes)
                .map_err(|e| e.to_string())?;
            opts = opts.with_projection_mask(mask);
        }

        let schema_json = message_to_json_schema_string_with_fds(pool, TOUR_FDS_BYTES, desc, &opts)
            .map_err(|e| e.to_string())?;
        let fp = schema_fingerprint(pool, desc);

        let intel_mask = sieve.mask_for_class("team_intel").ok();
        let ref_mask = sieve.mask_for_class("referee_enclave").ok();
        let mut field_rows = Vec::new();
        for f in desc.fields() {
            let num = f.number();
            let name = f.name();
            let plane = if intel_mask.is_some_and(|m| m.contains(num)) {
                "team_intel (hard + epoch-salted)"
            } else if ref_mask.is_some_and(|m| m.contains(num)) {
                "referee_enclave (hard + AEAD + salted)"
            } else {
                "public"
            };
            field_rows.push(json_obj(vec![
                ("num", ju64(u64::from(num))),
                ("name", jstr(name)),
                ("plane", jstr(plane)),
            ]));
        }

        Ok(json_obj(vec![
            ("proto_source", jstr(TOUR_WORLD_PROTO_SRC)),
            ("schema_fingerprint", jstr(fp.to_string())),
            ("plane_filter", jstr(view)),
            ("json_schema", jstr(schema_json)),
            ("fields", JsonValue::Array(field_rows)),
        ]))
    }

    // -----------------------------------------------------------------------
    // Step 2: Real COW Fork, ProtoDraft Canonical Diff & 4-Ary Chunk Overwrite
    // -----------------------------------------------------------------------
    fn op_cow_fork(&self, req: &JsonValue) -> Result<JsonValue, String> {
        let alg = alg_from_name(get_str(req, "alg", "sha256"));
        let terrain_len = (get_u64(req, "terrain_len", get_u64(req, "bundle_len", 16384)) as usize)
            .clamp(128, 32768);
        let base = build_world_arc(
            RedactionMode::None,
            "highlands",
            true,
            4900,
            "clear",
            "planning",
            "wedge",
            "SEED-4091-A",
            terrain_len,
        );

        let biome = get_str(req, "biome", "highlands");
        let tick = get_u64(req, "tick", 4900);
        let weather = get_str(req, "weather", "clear");
        let phase = get_str(req, "phase", "planning");
        let formation = get_str(req, "formation", "wedge");
        let rng_seed = get_str(req, "rng_seed", "SEED-4091-A");

        let mut draft = ProtoDraft::new(base.root());
        draft
            .set(FieldPath::fields(&[4]), FieldValue::string(biome))
            .map_err(|e| e.to_string())?;
        draft
            .set(
                FieldPath::fields(&[6, 1]),
                FieldValue::Scalar(Scalar::Uint64(tick)),
            )
            .map_err(|e| e.to_string())?;
        draft
            .set(FieldPath::fields(&[6, 2]), FieldValue::string(weather))
            .map_err(|e| e.to_string())?;
        draft
            .set(FieldPath::fields(&[6, 3]), FieldValue::string(phase))
            .map_err(|e| e.to_string())?;
        draft
            .set(FieldPath::fields(&[8, 3]), FieldValue::string(formation))
            .map_err(|e| e.to_string())?;
        draft
            .set(FieldPath::fields(&[9, 2]), FieldValue::string(rng_seed))
            .map_err(|e| e.to_string())?;

        let diff = draft.finish();
        let mut forked = base.fork(&diff).map_err(|e| e.to_string())?;

        // Apply real 4-ary sub-chunk PatchTree::Overwrite for any clicked 4 KiB terrain tiles.
        let mut patch = PatchTree::new();
        let mut dirty_chunks = Vec::new();
        if let Some(JsonValue::Array(arr)) = req.get("dirty_chunks") {
            let num_chunks = if terrain_len > 256 {
                terrain_len.div_ceil(4096)
            } else {
                1
            };
            for item in arr {
                if let JsonValue::Number(s) = item
                    && let Ok(idx) = s.parse::<usize>()
                    && idx < num_chunks
                {
                    let off = (idx * 4096) as u64;
                    let patch_len = 16.min(terrain_len - idx * 4096);
                    let replacement = Bytes::from(vec![0xA5u8; patch_len]);
                    patch
                        .insert_byte_overwrite(FieldPath::fields(&[7]), off, replacement)
                        .map_err(|e| e.to_string())?;
                    dirty_chunks.push(idx);
                }
            }
        }
        if !patch.is_empty() {
            forked = forked.fork_patch(&patch).map_err(|e| e.to_string())?;
        }

        // Measure exact real pointer-sharing (`Arc::ptr_eq`) and dehydrated storage delta in `MemProvider`!
        let sub_shared = |fnum: u32| -> bool {
            match (
                base.root().fields().get(&fnum),
                forked.root().fields().get(&fnum),
            ) {
                (
                    Some(FieldValue::Message(NodeRef::Hot(a))),
                    Some(FieldValue::Message(NodeRef::Hot(b))),
                ) => Arc::ptr_eq(a, b),
                _ => false,
            }
        };

        let env_shared = sub_shared(6);
        let intel_shared = sub_shared(8);
        let vault_shared = sub_shared(9);

        let provider = MemProvider::new();
        let snap0 = provider.snapshot().map_err(|e| e.to_string())?;
        let mut tx0 = provider.begin_write().map_err(|e| e.to_string())?;
        let base_root =
            dehydrate_into_tx(&base, alg.as_ref(), &snap0, &mut tx0).map_err(|e| e.to_string())?;
        drop(snap0);
        tx0.commit(SyncMode::Synced).map_err(|e| e.to_string())?;

        let snap1 = provider.snapshot().map_err(|e| e.to_string())?;
        let base_closure = verify_closure(
            [(base_root, ExpectedBlockKind::Node)],
            Some(RedactionMode::None),
            |h| snap1.get(h),
        )
        .map_err(|e| e.to_string())?;
        let base_blocks = base_closure.len();

        let mut tx1 = provider.begin_write().map_err(|e| e.to_string())?;
        let fork_root = dehydrate_into_tx(&forked, alg.as_ref(), &snap1, &mut tx1)
            .map_err(|e| e.to_string())?;
        drop(snap1);
        tx1.commit(SyncMode::Synced).map_err(|e| e.to_string())?;

        let snap2 = provider.snapshot().map_err(|e| e.to_string())?;
        let fork_closure = verify_closure(
            [(fork_root, ExpectedBlockKind::Node)],
            Some(RedactionMode::None),
            |h| snap2.get(h),
        )
        .map_err(|e| e.to_string())?;
        let new_blocks = fork_closure
            .keys()
            .filter(|h| !base_closure.contains_key(*h))
            .count();

        let sub_hash = |arc: &ProtoArc, fnum: u32| -> Result<String, String> {
            match arc.root().fields().get(&fnum) {
                Some(FieldValue::Message(NodeRef::Hot(n))) => Ok(short_hash(
                    n.hash_for(alg.as_ref()).map_err(|e| e.to_string())?,
                )),
                _ => Ok("none".into()),
            }
        };

        let diff_lines: Vec<String> = diff.edits().iter().map(|e| format!("  {:?}", e)).collect();

        Ok(json_obj(vec![
            ("algorithm", jstr(alg.algorithm_id().to_string())),
            ("base_root", jstr(base_root.to_string())),
            ("fork_root", jstr(fork_root.to_string())),
            ("base_root_short", jstr(short_hash(base_root))),
            ("fork_root_short", jstr(short_hash(fork_root))),
            ("base_blocks", ju64(base_blocks as u64)),
            ("new_blocks_written", ju64(new_blocks as u64)),
            ("terrain_len", ju64(terrain_len as u64)),
            ("is_chunked", jbool(terrain_len > 256)),
            (
                "chunk_count",
                ju64(if terrain_len > 256 {
                    terrain_len.div_ceil(4096) as u64
                } else {
                    1
                }),
            ),
            ("env_shared", jbool(env_shared)),
            ("intel_shared", jbool(intel_shared)),
            ("vault_shared", jbool(vault_shared)),
            ("env_hash", jstr(sub_hash(&forked, 6)?)),
            ("intel_hash", jstr(sub_hash(&forked, 8)?)),
            ("vault_hash", jstr(sub_hash(&forked, 9)?)),
            ("diff_edit_count", ju64(diff.edits().len() as u64)),
            (
                "diff_text",
                jstr(if diff_lines.is_empty() && dirty_chunks.is_empty() {
                    "FieldDiff []  // identical to base WorldState".into()
                } else {
                    format!(
                        "FieldDiff [\n{}\n]\nPatchTree::Overwrite tiles: {:?}",
                        diff_lines.join("\n"),
                        dirty_chunks
                    )
                }),
            ),
        ]))
    }

    // -----------------------------------------------------------------------
    // Step 3: Real RedactionMode (None vs PlainHash), ProofEnvelope & SaltedRecordTree
    // -----------------------------------------------------------------------
    fn op_disclosure_verify(&self, req: &JsonValue) -> Result<JsonValue, String> {
        let mode = if get_str(req, "mode", "plainhash") == "none" {
            RedactionMode::None
        } else {
            RedactionMode::PlainHash
        };
        let tamper = get_bool(req, "tamper", false);
        let epoch = get_u64(req, "epoch", 1);
        let prove_field = get_u64(req, "prove_field", 4) as u32;

        let mut redacted = Vec::new();
        if let Some(JsonValue::Array(arr)) = req.get("redacted_fields") {
            for item in arr {
                if let JsonValue::Number(s) = item
                    && let Ok(n) = s.parse::<u32>()
                {
                    redacted.push(n);
                }
            }
        }

        let sha = Sha256Alg::new();
        let full = build_world_arc(
            mode,
            "highlands",
            true,
            4900,
            "clear",
            "planning",
            "wedge",
            "SEED-4091-A",
            128,
        );
        let full_root = full.root_hash(&sha).map_err(|e| e.to_string())?;

        // Project away `redacted` fields using real `ProtoArc::select` + descriptor `field_kinds`.
        let pool = shared_pool();
        let ws_desc = pool
            .message_by_name(WORLD_MESSAGE)
            .ok_or_else(|| "WorldState missing".to_string())?;
        let kinds = protoarc::wire_codec::field_kinds(pool, ws_desc).map_err(|e| e.to_string())?;
        let keep_paths: Vec<FieldPath> = (1u32..=9)
            .filter(|f| !redacted.contains(f))
            .map(|f| FieldPath::fields(&[f]))
            .collect();

        let select_res = full
            .select(&keep_paths, &kinds)
            .map(|r| r.into_arc())
            .map_err(|e| e.to_string());

        let (projected, projected_root, root_invariant, select_err) = match select_res {
            Ok(p) => {
                let pr = p.root_hash(&sha).map_err(|e| e.to_string())?;
                let inv = pr == full_root;
                (Some(p), Some(pr), inv, None)
            }
            Err(e) => (None, None, false, Some(e)),
        };

        // Generate real ProofEnvelope::Field for `prove_field` and verify offline via protoarc-rule!
        let path = FieldPath::fields(&[prove_field]);
        let proof_res = if let Some(ref e) = select_err {
            Err(format!("select() refused fail-closed in {mode:?}: {e}"))
        } else if redacted.contains(&prove_field) {
            Err("cannot prove a redacted field — disclose it first".to_string())
        } else {
            projected
                .as_ref()
                .unwrap()
                .prove_with(&path, &sha)
                .map_err(|e| e.to_string())
        };

        let (envelope_bytes_len, envelope_hex, verify_ok, verify_msg) = match proof_res {
            Ok(fp) => {
                let mut wire = ProofEnvelope::Field(fp).to_wire_bytes();
                let len = wire.len();
                let hex_preview = hex_bytes(&wire[..wire.len().min(36)]);
                if tamper && let Some(last) = wire.last_mut() {
                    *last ^= 0xFF;
                }
                match protoarc::decode_proof_envelope(&wire) {
                    Ok(ProofEnvelope::Field(decoded_fp)) => {
                        let valid = protoarc::rule::verify_proof(
                            full_root,
                            &decoded_fp,
                            &protoarc::provisional_chunk_config(),
                            mode,
                        );
                        (
                            len,
                            hex_preview,
                            valid,
                            if valid {
                                "STATUS_VALID (0) — protoarc-rule verified FieldProof against full_root"
                                    .to_string()
                            } else {
                                "STATUS_INVALID (1) — protoarc-rule rejected tampered or mismatched proof"
                                    .to_string()
                            },
                        )
                    }
                    Ok(_) => (
                        len,
                        hex_preview,
                        false,
                        "unexpected envelope variant".into(),
                    ),
                    Err(e) => (
                        len,
                        hex_preview,
                        false,
                        format!("STATUS_MALFORMED (-1) — canonical proof_codec refused bytes: {e}"),
                    ),
                }
            }
            Err(e) => (0, String::new(), false, e),
        };

        // Real EpochSaltKey + SaltedRecordTree on low-entropy bool field 5 (`storm_active`)
        let salt_key = EpochSaltKey::derive(&[0x5A; 32], epoch);
        let salted_tree = SaltedRecordTree::build(
            &salt_key,
            b"world-4091",
            &[
                (vec![5], vec![1]),
                (vec![8, 2], b"ALPHA-7".to_vec()),
                (vec![9, 2], b"SEED-4091-A".to_vec()),
            ],
        );
        let salted_proof = salted_tree.prove_leaf(0);
        let salted_ok = verify_salted_leaf_proof(salted_tree.root(), &salted_proof);

        let mut field_states = Vec::new();
        for fnum in 1u32..=9 {
            let state = match projected
                .as_ref()
                .and_then(|p| p.root().fields().get(&fnum))
            {
                Some(FieldValue::Stub { .. }) => "Stub (0x11, 32 B digest)",
                Some(FieldValue::Message(NodeRef::Cold(_))) => "Cold Message Hash (32 B)",
                Some(_) => "Disclosed",
                None => {
                    if redacted.contains(&fnum) {
                        "Refused in Mode::None (scalar needs PlainHash)"
                    } else {
                        "Omitted"
                    }
                }
            };
            field_states.push(json_obj(vec![
                ("num", ju64(u64::from(fnum))),
                ("state", jstr(state)),
                ("redacted", jbool(redacted.contains(&fnum))),
            ]));
        }

        Ok(json_obj(vec![
            ("mode", jstr(format!("{mode:?}"))),
            ("full_root", jstr(full_root.to_string())),
            (
                "projected_root",
                jstr(
                    projected_root
                        .map(|h| h.to_string())
                        .unwrap_or_else(|| "REFUSED (Mode::None cannot stub scalars)".into()),
                ),
            ),
            ("root_invariant", jbool(root_invariant)),
            ("envelope_bytes", ju64(envelope_bytes_len as u64)),
            ("envelope_hex_prefix", jstr(envelope_hex)),
            ("verify_ok", jbool(verify_ok)),
            ("verify_message", jstr(verify_msg)),
            ("salted_epoch", ju64(epoch)),
            ("salted_root", jstr(hex_bytes(&salted_tree.root()))),
            ("salted_leaf_salt", jstr(hex_bytes(&salted_proof.leaf_salt))),
            ("salted_verified", jbool(salted_ok)),
            ("fields", JsonValue::Array(field_states)),
        ]))
    }

    // -----------------------------------------------------------------------
    // Step 4: Live Simulation World + 3 Real Watching Subsystems (RegionMask + DerivedCache)
    // -----------------------------------------------------------------------
    fn op_mask_and_cache(&mut self, req: &JsonValue) -> Result<JsonValue, String> {
        let action = get_str(req, "action", "status");
        match action {
            "reset" => self.reset_sim_cache(),
            "biome" | "storm_active" | "env.tick" | "env.phase" | "terrain_map" | "team_intel"
            | "referee_vault" => {
                self.apply_sim_edit(action)?;
            }
            _ => {}
        }

        const BIOMES: [&str; 4] = ["highlands", "coast", "basin", "ridge"];
        const PHASES: [&str; 3] = ["planning", "executing", "resolved"];
        const FORMATIONS: [&str; 4] = ["wedge", "flank", "column", "hold"];
        let seed_letter = (b'A' + ((self.sim_seed_rev % 26) as u8)) as char;
        let seed_str = format!("SEED-4091-{seed_letter}");

        let world_fields = vec![
            json_obj(vec![
                ("key", jstr("biome")),
                ("label", jstr("biome")),
                ("value", jstr(format!("\"{}\"", BIOMES[self.sim_biome_idx]))),
                ("action_label", jstr("Next biome")),
                ("plane", jstr("public")),
            ]),
            json_obj(vec![
                ("key", jstr("storm_active")),
                ("label", jstr("storm_active")),
                ("value", jstr(if self.sim_storm { "true" } else { "false" })),
                ("action_label", jstr("Toggle")),
                ("plane", jstr("public")),
            ]),
            json_obj(vec![
                ("key", jstr("env.tick")),
                ("label", jstr("env.tick")),
                ("value", jstr(format!("tick {}", self.sim_tick))),
                ("action_label", jstr("+10 ticks")),
                ("plane", jstr("public")),
            ]),
            json_obj(vec![
                ("key", jstr("env.phase")),
                ("label", jstr("env.phase")),
                ("value", jstr(format!("\"{}\"", PHASES[self.sim_phase_idx]))),
                ("action_label", jstr("Cycle phase")),
                ("plane", jstr("public")),
            ]),
            json_obj(vec![
                ("key", jstr("terrain_map")),
                ("label", jstr("terrain_map")),
                (
                    "value",
                    jstr(format!("v{} · 64 KiB (16 tiles)", self.sim_terrain_rev)),
                ),
                ("action_label", jstr("Patch tile #0")),
                ("plane", jstr("public")),
            ]),
            json_obj(vec![
                ("key", jstr("team_intel")),
                ("label", jstr("team_intel")),
                (
                    "value",
                    jstr(format!(
                        "formation: \"{}\" (ALPHA-7)",
                        FORMATIONS[self.sim_formation_idx]
                    )),
                ),
                ("action_label", jstr("Change orders")),
                ("plane", jstr("team_intel")),
            ]),
            json_obj(vec![
                ("key", jstr("referee_vault")),
                ("label", jstr("referee_vault")),
                ("value", jstr(seed_str)),
                ("action_label", jstr("Rotate seed")),
                ("plane", jstr("referee_enclave")),
            ]),
        ];

        let mut hit_this_edit = 0u64;
        let service_rows: Vec<JsonValue> = self
            .sim_last_services
            .iter()
            .map(|s| {
                if s.cache_hit {
                    hit_this_edit += 1;
                }
                json_obj(vec![
                    ("id", jstr(s.id)),
                    ("name", jstr(s.name)),
                    ("mask_plain", jstr(s.mask_plain)),
                    (
                        "fields",
                        JsonValue::Array(s.fields.iter().map(|f| jstr(*f)).collect()),
                    ),
                    ("overlapped", jbool(s.overlapped)),
                    ("cache_hit", jbool(s.cache_hit)),
                    ("prev_hash", jstr(s.prev_hash.clone())),
                    ("curr_hash", jstr(s.curr_hash.clone())),
                ])
            })
            .collect();

        let total_checks = self.sim_total_hits + self.sim_total_recomputes;
        let saved_pct = (self.sim_total_hits * 100)
            .checked_div(total_checks)
            .unwrap_or(0);

        Ok(json_obj(vec![
            ("version", ju64(self.sim_version)),
            ("last_field", jstr(self.sim_last_field.clone())),
            ("last_desc", jstr(self.sim_last_desc.clone())),
            ("world_fields", JsonValue::Array(world_fields)),
            ("services", JsonValue::Array(service_rows)),
            ("hits_this_edit", ju64(hit_this_edit)),
            ("total_hits", ju64(self.sim_total_hits)),
            ("total_recomputes", ju64(self.sim_total_recomputes)),
            ("saved_pct", ju64(saved_pct)),
        ]))
    }

    // -----------------------------------------------------------------------
    // Step 5: Real Cold-Spine OrderedProtoMap, 2D MortonBox & fold_cold_roots
    // -----------------------------------------------------------------------
    fn op_morton_fold(&self, req: &JsonValue) -> Result<JsonValue, String> {
        let alg = alg_from_name(get_str(req, "alg", "sha256"));
        let max_ranges = (get_u64(req, "max_ranges", 4) as usize).clamp(1, 16);
        let split_count = match get_u64(req, "splits", 4) {
            1 => 1usize,
            2 => 2usize,
            _ => 4usize,
        };
        let mut x0 = get_u64(req, "x0", 2).min(15);
        let mut x1 = get_u64(req, "x1", 9).min(15);
        let mut y0 = get_u64(req, "y0", 3).min(15);
        let mut y1 = get_u64(req, "y1", 10).min(15);
        if x0 > x1 {
            std::mem::swap(&mut x0, &mut x1);
        }
        if y0 > y1 {
            std::mem::swap(&mut y0, &mut y1);
        }

        let mut points: Vec<(u64, u64)> = Vec::new();
        if let Some(JsonValue::Array(arr)) = req.get("points") {
            for item in arr {
                if let JsonValue::Array(pair) = item
                    && pair.len() == 2
                    && let (JsonValue::Number(xs), JsonValue::Number(ys)) = (&pair[0], &pair[1])
                    && let (Ok(x), Ok(y)) = (xs.parse::<u64>(), ys.parse::<u64>())
                {
                    points.push((x.min(15), y.min(15)));
                }
            }
        }
        if points.is_empty() {
            points = vec![
                (2, 3),
                (3, 4),
                (4, 5),
                (5, 4),
                (6, 7),
                (8, 8),
                (9, 9),
                (11, 2),
                (13, 4),
                (14, 12),
                (1, 14),
                (4, 12),
                (10, 11),
                (7, 6),
                (12, 13),
                (3, 9),
            ];
        }

        let query = MortonBox::<2>::new([x0, y0], [x1, y1])
            .ok_or_else(|| "invalid MortonBox".to_string())?;
        let z_ranges = query.decompose_ranges(max_ranges);

        let mut oracle = OrderedProtoMap::new();
        let mut rows: Vec<(Vec<u8>, Bytes, u64, u64)> = Vec::with_capacity(points.len());
        for (idx, &(x, y)) in points.iter().enumerate() {
            let key = OrderedKey::from_morton_with_tie([x, y], (idx + 1) as u64);
            let val = Bytes::from(format!("sector({x},{y})"));
            oracle = oracle.insert(key.as_bytes(), val.clone());
            rows.push((key.into_bytes(), val, x, y));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        let oracle_root = oracle.root_hash(alg.as_ref()).map_err(|e| e.to_string())?;

        let opts = DecodeOptions::untrusted();
        let mut providers = Vec::with_capacity(split_count);
        let mut split_roots = Vec::with_capacity(split_count);
        let mut split_info = Vec::with_capacity(split_count);
        let step = 256u16 / (split_count as u16);
        let mut splits_touched = 0usize;

        for s in 0..split_count {
            let lo_byte = (s as u16 * step) as u8;
            let hi_byte = (((s + 1) as u16 * step) - 1) as u8;
            let mut delta = OrderedDelta::new();
            let mut count = 0usize;
            for (k, v, _, _) in &rows {
                let z_low_byte = k[15];
                if z_low_byte >= lo_byte && z_low_byte <= hi_byte {
                    delta.insert(k.clone(), v.clone());
                    count += 1;
                }
            }
            let prov = MemProvider::new();
            let root = if count > 0 {
                let snap0 = prov.snapshot().map_err(|e| e.to_string())?;
                let mut tx = prov.begin_write().map_err(|e| e.to_string())?;
                let (r, _) = delta
                    .apply_cold_into_tx(None, alg.as_ref(), &snap0, &mut tx, &opts)
                    .map_err(|e| e.to_string())?;
                drop(snap0);
                tx.commit(SyncMode::Synced).map_err(|e| e.to_string())?;
                Some(r)
            } else {
                None
            };

            let overlaps = z_ranges.iter().any(|zr| {
                let (s_lo, s_hi) = zr.range_bounds();
                let z0 = s_lo.get(15).copied().unwrap_or(0);
                let z1 = s_hi
                    .as_ref()
                    .and_then(|b| b.get(15).copied())
                    .map(|b| b.saturating_sub(1))
                    .unwrap_or(255);
                !(z1 < lo_byte || z0 > hi_byte)
            });
            if overlaps {
                splits_touched += 1;
            }
            split_info.push(json_obj(vec![
                ("split", ju64(s as u64)),
                ("range", jstr(format!("0x{lo_byte:02x}..=0x{hi_byte:02x}"))),
                ("rows", ju64(count as u64)),
                ("touched", jbool(overlaps)),
                (
                    "root",
                    jstr(root.map(short_hash).unwrap_or_else(|| "empty".into())),
                ),
            ]));
            if let Some(r) = root {
                providers.push(prov);
                split_roots.push(r);
            }
        }

        let snaps: Vec<_> = providers
            .iter()
            .map(|p| p.snapshot().map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        let pairs: Vec<(TreeHash, &dyn BlockReader)> = split_roots
            .iter()
            .copied()
            .zip(snaps.iter().map(|s| s as &dyn BlockReader))
            .collect();

        let folded = fold_cold_roots(&pairs, alg.as_ref(), &opts).map_err(|e| e.to_string())?;
        let exact_match = folded.root_hash == oracle_root;

        let reader = protoarc::FoldedBlockReader::new(
            &folded.overlay,
            snaps.iter().map(|s| s as &dyn BlockReader).collect(),
        );
        let proof = prove_cold_morton_box::<2, _>(
            folded.root_hash,
            &query,
            max_ranges,
            &reader,
            alg.as_ref(),
            &opts,
        )
        .map_err(|e| e.to_string())?;
        let verified = verify_morton_box_proof(folded.root_hash, &query, &proof, alg.as_ref())
            .map_err(|e| e.to_string())?;

        let mut range_pairs = Vec::new();
        for zr in &z_ranges {
            let (lo, hi) = zr.range_bounds();
            let a = lo.get(15).copied().unwrap_or(0);
            let b = hi
                .as_ref()
                .and_then(|v| v.get(15).copied())
                .map(|x| x.saturating_sub(1))
                .unwrap_or(255);
            range_pairs.push(JsonValue::Array(vec![
                ju64(u64::from(a)),
                ju64(u64::from(b)),
            ]));
        }

        Ok(json_obj(vec![
            ("algorithm", jstr(alg.algorithm_id().to_string())),
            ("oracle_root", jstr(oracle_root.to_string())),
            ("folded_root", jstr(folded.root_hash.to_string())),
            ("bit_exact_match", jbool(exact_match)),
            ("z_range_count", ju64(z_ranges.len() as u64)),
            ("z_ranges_byte15", JsonValue::Array(range_pairs)),
            ("splits_touched", ju64(splits_touched as u64)),
            ("total_splits", ju64(split_count as u64)),
            ("fold_blocks_read", ju64(folded.stats.blocks_read as u64)),
            (
                "fold_cold_reused",
                ju64(folded.stats.cold_subtrees_reused as u64),
            ),
            (
                "proof_verified_matches",
                ju64(verified.entries.len() as u64),
            ),
            ("splits", JsonValue::Array(split_info)),
        ]))
    }

    // -----------------------------------------------------------------------
    // Step 6: Real MemProvider + Fail-Closed `verify_closure` Fault Injection
    // -----------------------------------------------------------------------
    fn op_closure_audit(&self, req: &JsonValue) -> Result<JsonValue, String> {
        let fault = get_str(req, "fault", "none");
        let sha = Sha256Alg::new();

        let world_arc = build_world_arc(
            RedactionMode::None,
            "highlands",
            true,
            4900,
            "clear",
            "planning",
            "wedge",
            "SEED-4091-A",
            12 * 1024,
        );
        let provider = MemProvider::new();
        let snap0 = provider.snapshot().map_err(|e| e.to_string())?;
        let mut tx = provider.begin_write().map_err(|e| e.to_string())?;
        let world_root =
            dehydrate_into_tx(&world_arc, &sha, &snap0, &mut tx).map_err(|e| e.to_string())?;

        let mut delta = OrderedDelta::new();
        delta.insert(
            b"world:4091".to_vec(),
            Bytes::copy_from_slice(world_root.as_bytes()),
        );
        let (idx_root, _) = delta
            .apply_cold_into_tx(None, &sha, &snap0, &mut tx, &DecodeOptions::untrusted())
            .map_err(|e| e.to_string())?;
        drop(snap0);
        tx.commit(SyncMode::Synced).map_err(|e| e.to_string())?;

        let snap = provider.snapshot().map_err(|e| e.to_string())?;
        let clean = verify_closure(
            [
                (world_root, ExpectedBlockKind::Node),
                (idx_root, ExpectedBlockKind::Bucket),
            ],
            Some(RedactionMode::None),
            |h| snap.get(h),
        )
        .map_err(|e| e.to_string())?;

        let chunk_leaf_hash = clean
            .iter()
            .find(|(_, v)| v.kind == BlockKind::ByteChunkLeaf)
            .map(|(h, _)| *h);

        let audit_res = verify_closure(
            [
                (world_root, ExpectedBlockKind::Node),
                (idx_root, ExpectedBlockKind::Bucket),
            ],
            Some(RedactionMode::None),
            |h| {
                let orig = snap.get(h)?;
                match fault {
                    "bitflip" if *h == idx_root => {
                        let mut b = orig.unwrap().to_vec();
                        if let Some(last) = b.last_mut() {
                            *last ^= 0xFF;
                        }
                        Ok(Some(Bytes::from(b)))
                    }
                    "swap_bytes_string" if Some(*h) == chunk_leaf_hash => {
                        let mut b = orig.unwrap().to_vec();
                        if let Some(last) = b.last_mut() {
                            *last ^= 0x01;
                        }
                        Ok(Some(Bytes::from(b)))
                    }
                    "legacy_v2" if *h == world_root => {
                        let mut b = orig.unwrap().to_vec();
                        b[..4].copy_from_slice(b"PAB3");
                        Ok(Some(Bytes::from(b)))
                    }
                    "mix_plainhash" if *h == idx_root => {
                        let mut b = orig.unwrap().to_vec();
                        b[..4].copy_from_slice(b"PH3B");
                        Ok(Some(Bytes::from(b)))
                    }
                    "missing_leaf" if Some(*h) == chunk_leaf_hash => Ok(None),
                    _ => Ok(orig),
                }
            },
        );

        let mut block_rows = Vec::new();
        for (h, vb) in &clean {
            let status = match fault {
                "bitflip" | "mix_plainhash" if *h == idx_root => "REJECTED",
                "legacy_v2" if *h == world_root => "REJECTED",
                "swap_bytes_string" | "missing_leaf" if Some(*h) == chunk_leaf_hash => "REJECTED",
                _ => "PASS",
            };
            block_rows.push(json_obj(vec![
                ("hash", jstr(short_hash(*h))),
                ("kind", jstr(format!("{:?}", vb.kind))),
                ("children", ju64(vb.children.len() as u64)),
                ("status", jstr(status)),
            ]));
        }

        match audit_res {
            Ok(verified) => Ok(json_obj(vec![
                ("passed", jbool(true)),
                ("verified_count", ju64(verified.len() as u64)),
                (
                    "verdict",
                    jstr(format!(
                        "OK — protoarc::verify_closure verified all {} blocks (PA3M, PA3B, PA3R, PA3L) fail-closed.",
                        verified.len()
                    )),
                ),
                ("blocks", JsonValue::Array(block_rows)),
            ])),
            Err(e) => Ok(json_obj(vec![
                ("passed", jbool(false)),
                ("verified_count", ju64(0)),
                ("verdict", jstr(format!("FAIL-CLOSED REJECTED: {e}"))),
                ("blocks", JsonValue::Array(block_rows)),
            ])),
        }
    }

    // -----------------------------------------------------------------------
    // Step 7: Real MultiRep JSON Splicing & Real ArcStar Multi-ABI Layout Lowering
    // -----------------------------------------------------------------------
    fn op_multirep_and_arcstar(&self, req: &JsonValue) -> Result<JsonValue, String> {
        let pool = shared_pool();
        let ws_desc = pool
            .message_by_name(WORLD_MESSAGE)
            .ok_or_else(|| "WorldState missing".to_string())?;

        let tick = get_u64(req, "tick", 4900);
        let use_proto_names = get_bool(req, "snake_case", false);
        let allow_raw = get_bool(req, "allow_raw", true);

        let raw_json = Bytes::from_static(
            br#"{
  "worldId": "4091",
  "biome": "highlands",
  "stormActive": true,
  "env": {"tick": "4900", "weather": "clear", "phase": "planning"},
  "teamIntel": {  "commander": "Commander Nova",  "squadId": "ALPHA-7",  "formation": "wedge"  },
  "refereeVault": {  "objective": "Capture ridge relay before tick 6000",  "rngSeed": "SEED-4091-A"  }
}"#,
        );
        let arena = RepArena::new();
        let multi = from_json_multirep(
            pool,
            ws_desc,
            raw_json,
            RedactionMode::None,
            &JsonDecodeOptions::default(),
        )
        .map_err(|e| e.to_string())?;
        multi.index_into_arena(&arena).map_err(|e| e.to_string())?;

        let updated = if tick == 4900 {
            multi
        } else {
            let diff = FieldDiff::new(vec![FieldEdit::set(
                FieldPath::fields(&[6, 1]),
                FieldValue::Scalar(Scalar::Uint64(tick)),
            )]);
            multi.fork_multirep(&diff).map_err(|e| e.to_string())?
        };

        let enc_opts = JsonEncodeOptions::default()
            .use_proto_names(use_proto_names)
            .reuse_mode(if allow_raw {
                JsonReuseMode::CanonicalOrRaw
            } else {
                JsonReuseMode::CanonicalOnly
            });
        let (emitted, emit_stats) =
            to_json_multirep(pool, ws_desc, &updated, &enc_opts).map_err(|e| e.to_string())?;
        let arena_stats = arena.stats();

        // Real ArcStar Multi-ABI `protoarc-layout` lowering (`TelemetryFrame`)!
        let tel_desc = pool
            .message_by_name(TELEMETRY_MESSAGE)
            .ok_or_else(|| "TelemetryFrame missing".to_string())?;
        let device_id = get_u64(req, "device_id", 42) as u32;
        let sample_bytes = get_u64(req, "sample_bytes", 1_048_576);
        let cpu_pct = get_u64(req, "cpu_pct", 37) as u32;

        let mut tel_fields = BTreeMap::new();
        tel_fields.insert(1, FieldValue::Scalar(Scalar::Uint32(device_id)));
        tel_fields.insert(2, FieldValue::Scalar(Scalar::Uint64(sample_bytes)));
        tel_fields.insert(3, FieldValue::Scalar(Scalar::Uint32(cpu_pct)));
        tel_fields.insert(4, FieldValue::Scalar(Scalar::Uint32(0x0003)));
        tel_fields.insert(5, FieldValue::Scalar(Scalar::Uint32(9)));
        let tel_node = ProtoNode::new(RedactionMode::None, tel_fields, Vec::new());

        let lp64_scheme = LayoutScheme::x86_64();
        let be32_scheme = LayoutScheme::be32();
        let lp64_bytes =
            to_layout(&lp64_scheme, pool, tel_desc, &tel_node).map_err(|e| e.to_string())?;
        let be32_bytes =
            to_layout(&be32_scheme, pool, tel_desc, &tel_node).map_err(|e| e.to_string())?;

        let arc_lp64 = ProtoArc::from_node(Arc::new(
            from_layout(
                &lp64_scheme,
                pool,
                tel_desc,
                lp64_bytes.as_slice(),
                0,
                RedactionMode::None,
            )
            .map_err(|e| e.to_string())?
            .node,
        ));
        let arc_be32 = ProtoArc::from_node(Arc::new(
            from_layout(
                &be32_scheme,
                pool,
                tel_desc,
                be32_bytes.as_slice(),
                0,
                RedactionMode::None,
            )
            .map_err(|e| e.to_string())?
            .node,
        ));
        let h_lp64 = arc_lp64.tree_hash();
        let h_be32 = arc_be32.tree_hash();

        Ok(json_obj(vec![
            (
                "json_out",
                jstr(String::from_utf8_lossy(&emitted).into_owned()),
            ),
            ("subtrees_reused", ju64(emit_stats.subtrees_reused as u64)),
            ("subtrees_encoded", ju64(emit_stats.subtrees_encoded as u64)),
            ("bytes_reused", ju64(emit_stats.bytes_reused as u64)),
            ("bytes_encoded", ju64(emit_stats.bytes_encoded as u64)),
            ("arena_links", ju64(arena_stats.links as u64)),
            ("arena_buffers", ju64(arena_stats.mreps_resident as u64)),
            ("telemetry_proto", jstr(TOUR_TELEMETRY_PROTO_SRC)),
            ("lp64_hex", jstr(hex_bytes(&lp64_bytes))),
            ("lp64_len", ju64(lp64_bytes.len() as u64)),
            ("be32_hex", jstr(hex_bytes(&be32_bytes))),
            ("be32_len", ju64(be32_bytes.len() as u64)),
            ("lp64_hash", jstr(h_lp64.to_string())),
            ("be32_hash", jstr(h_be32.to_string())),
            ("abi_hash_match", jbool(h_lp64 == h_be32)),
        ]))
    }

    // -----------------------------------------------------------------------
    // Step 8: Real Zero-Serde `CutTransitionWitness` & Scoped Encrypted Hard Disclosure Planes
    // -----------------------------------------------------------------------
    fn op_zk_and_padb(&mut self, req: &JsonValue) -> Result<JsonValue, String> {
        let action = get_str(req, "action", "status");
        let role = get_str(req, "role", "public-only");
        let sha = Sha256Alg::new();
        let cfg = protoarc::provisional_chunk_config();
        let count_path = derived_index_count_path(DERIVED_IDX_NAME, "highlands");

        let mut witness_bytes_len = 0usize;
        let mut journal_bytes_len = 0usize;
        let mut guest_passed = true;

        match action {
            "append" => {
                let next_key = format!("world:{:05}", self.zk_count);
                let new_rec = make_zk_record("highlands", self.zk_count);
                let s1 = self
                    .zk_state
                    .fork(&FieldDiff::new(vec![FieldEdit::set(
                        FieldPath::new(vec![PathStep::key(1, MapKey::String(next_key.clone()))]),
                        FieldValue::Message(NodeRef::hot(new_rec)),
                    )]))
                    .map_err(|e| e.to_string())?;
                let (idx1, mut w) = self
                    .zk_index
                    .build_transition_witness(&self.zk_state, &s1, &sha)
                    .map_err(|e| e.to_string())?;
                w = w
                    .with_pre_index_read(
                        self.zk_index
                            .prove_inclusion_with(DERIVED_IDX_NAME, "highlands", &sha)
                            .map_err(|e| e.to_string())?,
                    )
                    .with_post_index_read(
                        idx1.prove_inclusion_with(DERIVED_IDX_NAME, "highlands", &sha)
                            .map_err(|e| e.to_string())?,
                    );
                let wire = w.to_wire_bytes();
                witness_bytes_len = wire.len();
                let journal = verify_cut_transition_wire_with_rule::<Sha256Hasher, _>(
                    &wire,
                    &cfg,
                    |witness| check_count_increment(witness, &count_path),
                )
                .map_err(|e| e.to_string())?;
                journal_bytes_len = journal
                    .into_tree_hash(AlgorithmId::SHA256)
                    .to_wire_bytes()
                    .len();
                self.zk_state = s1;
                self.zk_index = idx1;
                self.zk_cut_seq += 1;
                self.zk_count += 1;
                self.zk_last_verdict = format!(
                    "PASS: no-std verify_cut_transition_wire_with_rule verified append of {next_key} (witness={witness_bytes_len} B, journal={journal_bytes_len} B)."
                );
            }
            "try_overwrite" => {
                let ow = make_zk_record("highlands", 9999);
                let s1 = self
                    .zk_state
                    .fork(&FieldDiff::new(vec![FieldEdit::set(
                        FieldPath::new(vec![PathStep::key(
                            1,
                            MapKey::String("world:00000".into()),
                        )]),
                        FieldValue::Message(NodeRef::hot(ow)),
                    )]))
                    .map_err(|e| e.to_string())?;
                let (idx1, mut w) = self
                    .zk_index
                    .build_transition_witness(&self.zk_state, &s1, &sha)
                    .map_err(|e| e.to_string())?;
                w = w
                    .with_pre_index_read(
                        self.zk_index
                            .prove_inclusion_with(DERIVED_IDX_NAME, "highlands", &sha)
                            .map_err(|e| e.to_string())?,
                    )
                    .with_post_index_read(
                        idx1.prove_inclusion_with(DERIVED_IDX_NAME, "highlands", &sha)
                            .map_err(|e| e.to_string())?,
                    );
                let wire = w.to_wire_bytes();
                witness_bytes_len = wire.len();
                let res = verify_cut_transition_wire_with_rule::<Sha256Hasher, _>(
                    &wire,
                    &cfg,
                    |witness| check_count_increment(witness, &count_path),
                );
                guest_passed = res.is_ok();
                self.zk_last_verdict = format!(
                    "REJECTED ({:?}): Overwriting existing world:00000 left highlands sector count unchanged -> Cut #{} preserved!",
                    res.unwrap_err(),
                    self.zk_cut_seq
                );
            }
            "forge_index" => {
                let next_key = format!("world:{:05}", self.zk_count);
                let s1 = self
                    .zk_state
                    .fork(&FieldDiff::new(vec![FieldEdit::set(
                        FieldPath::new(vec![PathStep::key(1, MapKey::String(next_key))]),
                        FieldValue::Message(NodeRef::hot(make_zk_record(
                            "highlands",
                            self.zk_count,
                        ))),
                    )]))
                    .map_err(|e| e.to_string())?;
                let (_, mut w) = self
                    .zk_index
                    .build_transition_witness(&self.zk_state, &s1, &sha)
                    .map_err(|e| e.to_string())?;
                w.next_cut.cut_sequence += 7;
                let wire = w.to_wire_bytes();
                witness_bytes_len = wire.len();
                let res =
                    verify_cut_transition_wire_with_rule::<Sha256Hasher, _>(&wire, &cfg, |_| true);
                guest_passed = res.is_ok();
                self.zk_last_verdict = format!(
                    "REJECTED ({:?}): Forged cut_sequence jump failed canonical CutTransitionWitness verification!",
                    res.unwrap_err()
                );
            }
            "padb_shred" => {
                self.padb_enc = None;
            }
            "reset" => {
                self.zk_state = build_zk_ledger(32);
                self.zk_index = build_zk_index(&self.zk_state, self.zk_schema_digest, 10);
                self.zk_cut_seq = 10;
                self.zk_count = 32;
                self.zk_last_verdict =
                    "Reset ledger to Cut #10 (32 worlds) and restored EncryptedBlockStore.".into();
                self.reset_padb();
            }
            _ => {}
        }

        let (enc_status, enc_payload) = if role == "admin-vault" {
            if let Some(enc) = &self.padb_enc {
                self.padb_enc_reads += 1;
                let bytes = enc
                    .get(&self.padb_enc_root)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "missing encrypted block".to_string())?;
                (
                    "AEAD DECRYPTED",
                    format!(
                        "Decrypted {} B PA3M via ClassEpochKey (blinded key lookup ok)",
                        bytes.len()
                    ),
                )
            } else {
                (
                    "SHREDDED (H5)",
                    "ClassEpochKey & EncryptedBlockStore destroyed — permanently unreadable."
                        .into(),
                )
            }
        } else if self.padb_enc.is_none() {
            (
                "SHREDDED (H5)",
                "Domain destroyed; public domain proofs remain intact.".into(),
            )
        } else {
            (
                "WITHHELD (0 I/O)",
                "WithheldStub — 0 reads to EncryptedBlockStore.".into(),
            )
        };

        let pub_root = self.padb_pub_arc.tree_hash();
        let pub_fp = self
            .padb_pub_arc
            .prove_with(&FieldPath::fields(&[4]), &sha)
            .map_err(|e| e.to_string())?;
        let pub_proof_ok =
            protoarc::rule::verify_proof(pub_root, &pub_fp, &cfg, RedactionMode::None);
        let pub_env_len = ProofEnvelope::Field(pub_fp).to_wire_bytes().len();

        let cut_digest = self.zk_index.cut_digest().map_err(|e| e.to_string())?;
        Ok(json_obj(vec![
            ("cut_sequence", ju64(self.zk_cut_seq)),
            ("record_count", ju64(self.zk_count)),
            ("cut_digest", jstr(cut_digest.to_string())),
            ("cut_digest_short", jstr(short_hash(cut_digest))),
            ("witness_bytes", ju64(witness_bytes_len as u64)),
            ("journal_bytes", ju64(journal_bytes_len as u64)),
            ("guest_passed", jbool(guest_passed)),
            ("zk_verdict", jstr(self.zk_last_verdict.clone())),
            ("role", jstr(role)),
            ("enc_status", jstr(enc_status)),
            ("enc_payload", jstr(enc_payload)),
            ("enc_reads", ju64(self.padb_enc_reads)),
            ("pub_proof_ok", jbool(pub_proof_ok)),
            ("pub_envelope_bytes", ju64(pub_env_len as u64)),
        ]))
    }
}

fn make_zk_record(biome: &str, id: u64) -> ProtoNode {
    let mut m = BTreeMap::new();
    m.insert(1, FieldValue::string(biome));
    m.insert(2, FieldValue::Scalar(Scalar::Uint64(id)));
    ProtoNode::new(RedactionMode::None, m, Vec::new())
}

fn build_zk_ledger(n: u64) -> ProtoArc {
    let cfg = protoarc::provisional_chunk_config();
    let biomes = ["highlands", "coast", "basin", "ridge"];
    let mut entries = Vec::with_capacity(n as usize);
    for i in 0..n {
        let rec = make_zk_record(biomes[(i as usize) % biomes.len()], i);
        entries.push((
            MapKey::String(format!("world:{i:05}")),
            FieldValue::Message(NodeRef::Hot(Arc::new(rec))),
        ));
    }
    let mm = MerkleMap::from_entries_with_chunk_config(entries, cfg).expect("zk ledger map");
    ProtoArc::from_node(Arc::new(
        ProtoNode::with_config_and_scheme(
            protoarc::rule::NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 0 },
            BTreeMap::from([(1, FieldValue::MerkleMap(Arc::new(mm)))]),
            Vec::new(),
            cfg,
        )
        .expect("zk ledger root"),
    ))
}

fn build_zk_index(state: &ProtoArc, schema_digest: [u8; 32], seq: u64) -> CommittedDerivedIndex {
    let specs = [DeclaredDerivedIndexSpec::new(
        DERIVED_IDX_NAME,
        FieldPath::fields(&[1]),
        DeclaredDerivedIndexKind::CumulativeCount,
        1,
    )];
    CommittedDerivedIndex::build_with_config(
        state,
        &specs,
        schema_digest,
        seq,
        protoarc::provisional_chunk_config(),
        &Sha256Alg::new(),
    )
    .expect("build zk derived index")
}

fn check_count_increment(w: &CutTransitionWitness<[u8; 32]>, count_path: &FieldPath) -> bool {
    let extract = |reads: &[FieldProof<[u8; 32]>]| -> Option<u64> {
        reads.iter().find_map(|fp| {
            if fp.path != *count_path {
                return None;
            }
            match fp.value {
                ProofValue::Scalar(Scalar::Uint64(c)) => Some(c),
                _ => None,
            }
        })
    };
    let (Some(pre_c), Some(post_c)) = (extract(&w.pre_index_reads), extract(&w.post_index_reads))
    else {
        return false;
    };
    pre_c.checked_add(1) == Some(post_c)
}

// ---------------------------------------------------------------------------
// Zero-Dependency Linear-Memory C ABI for `wasm32-unknown-unknown`
// ---------------------------------------------------------------------------
#[cfg(target_arch = "wasm32")]
mod wasm_abi {
    use std::sync::Mutex;

    use super::*;

    static RUNTIME: OnceLock<Mutex<TourRuntime>> = OnceLock::new();
    static LAST_RESULT: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();

    #[unsafe(no_mangle)]
    pub extern "C" fn tour_alloc(len: usize) -> *mut u8 {
        let mut buf = Vec::<u8>::with_capacity(len);
        let ptr = buf.as_mut_ptr();
        core::mem::forget(buf);
        ptr
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn tour_dealloc(ptr: *mut u8, len: usize) {
        if !ptr.is_null() && len > 0 {
            let _ = unsafe { Vec::from_raw_parts(ptr, 0, len) };
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn tour_call(ptr: *const u8, len: usize) -> usize {
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(ptr, len) }
        };
        let input = core::str::from_utf8(slice).unwrap_or("{}");
        let rt = RUNTIME.get_or_init(|| Mutex::new(TourRuntime::new()));
        let response = rt.lock().expect("tour runtime lock").handle_json(input);
        let bytes = response.into_bytes();
        let out_len = bytes.len();
        let slot = LAST_RESULT.get_or_init(|| Mutex::new(Vec::new()));
        *slot.lock().expect("tour result lock") = bytes;
        out_len
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tour_result_ptr() -> *const u8 {
        let slot = LAST_RESULT.get_or_init(|| Mutex::new(Vec::new()));
        slot.lock().expect("tour result lock").as_ptr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(rt: &mut TourRuntime, req: &str) -> JsonValue {
        let raw = rt.handle_json(req);
        let v = parse_json_value(raw.as_bytes()).expect("valid JSON response");
        assert_eq!(
            v.get("ok").and_then(JsonValue::as_bool),
            Some(true),
            "raw={raw}"
        );
        v.get("data").cloned().unwrap()
    }

    #[test]
    fn all_eight_real_protoarc_tour_handlers_execute_end_to_end() {
        let mut rt = TourRuntime::new();

        // 0. Real 4-lever multi-step simulation rollout (World x Cohort x Steps x Pattern)
        let s0_br = call(
            &mut rt,
            r#"{"op":"sharing_scale","world_size":64,"cohort_size":32,"steps":8,"pattern":"branching"}"#,
        );
        let post_t0_shared: u64 = match s0_br.get("post_t0_shared_blocks").unwrap() {
            JsonValue::Number(s) => s.parse().unwrap(),
            _ => 0,
        };
        assert!(
            post_t0_shared >= 40,
            "expected substantial post-t0 mutated block sharing in branching rollout, got {post_t0_shared}"
        );
        let s0_conv = call(
            &mut rt,
            r#"{"op":"sharing_scale","world_size":64,"cohort_size":8,"steps":4,"pattern":"convergent"}"#,
        );
        let dedup: u64 = match s0_conv.get("cross_timeline_dedup_blocks").unwrap() {
            JsonValue::Number(s) => s.parse().unwrap(),
            _ => 0,
        };
        assert!(
            dedup >= 4,
            "expected cross-timeline deduplicated post-t0 blocks, got {dedup}"
        );
        // Verify scattered + localized both succeed cleanly across independent levers
        let _ = call(
            &mut rt,
            r#"{"op":"sharing_scale","world_size":256,"cohort_size":8,"steps":4,"pattern":"localized"}"#,
        );
        let _ = call(
            &mut rt,
            r#"{"op":"sharing_scale","world_size":16,"cohort_size":8,"steps":8,"pattern":"scattered"}"#,
        );

        // 1. Schema inspect
        let s1 = call(&mut rt, r#"{"op":"schema_inspect","plane":"public"}"#);
        assert!(
            s1.get("schema_fingerprint")
                .unwrap()
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );

        // 2. COW fork + 4-ary sub-chunk overwrite
        let s2 = call(
            &mut rt,
            r#"{"op":"cow_fork","alg":"blake3","tick":9900,"dirty_chunks":[2]}"#,
        );
        assert_eq!(
            s2.get("env_shared").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert_eq!(
            s2.get("intel_shared").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            s2.get("vault_shared").and_then(JsonValue::as_bool),
            Some(true)
        );

        // 3. PlainHash selective disclosure + tamper rejection + SaltedRecordTree
        let s3_ok = call(
            &mut rt,
            r#"{"op":"disclosure_verify","mode":"plainhash","redacted_fields":[5,8,9],"prove_field":4,"tamper":false,"epoch":2}"#,
        );
        assert_eq!(
            s3_ok.get("root_invariant").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            s3_ok.get("verify_ok").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            s3_ok.get("salted_verified").and_then(JsonValue::as_bool),
            Some(true)
        );

        let s3_bad = call(
            &mut rt,
            r#"{"op":"disclosure_verify","mode":"plainhash","redacted_fields":[5,8,9],"prove_field":4,"tamper":true,"epoch":2}"#,
        );
        assert_eq!(
            s3_bad.get("verify_ok").and_then(JsonValue::as_bool),
            Some(false)
        );

        // 4. Live Simulation World Masks + DerivedCache::memoize_derivation_for_mask
        let s4_init = call(&mut rt, r#"{"op":"mask_and_cache","action":"status"}"#);
        // Initial edit rotates referee_vault -> HUD & Spectator hit cache (2 hits), Referee recomputes
        assert_eq!(
            s4_init.get("hits_this_edit"),
            Some(&JsonValue::Number("2".into()))
        );
        let s4_tick = call(&mut rt, r#"{"op":"mask_and_cache","action":"env.tick"}"#);
        // Stepping env.tick hits Referee cache (1 hit), updates HUD & Spectator
        assert_eq!(
            s4_tick.get("hits_this_edit"),
            Some(&JsonValue::Number("1".into()))
        );

        // 5. Cold-spine OrderedProtoMap + 2D Morton + fold_cold_roots
        let s5 = call(
            &mut rt,
            r#"{"op":"morton_fold","alg":"keccak256","splits":4,"max_ranges":4,"x0":2,"x1":9,"y0":3,"y1":10}"#,
        );
        assert_eq!(
            s5.get("bit_exact_match").and_then(JsonValue::as_bool),
            Some(true)
        );

        // 6. Fail-closed verify_closure
        let s6_ok = call(&mut rt, r#"{"op":"closure_audit","fault":"none"}"#);
        assert_eq!(s6_ok.get("passed").and_then(JsonValue::as_bool), Some(true));
        let s6_bad = call(&mut rt, r#"{"op":"closure_audit","fault":"legacy_v2"}"#);
        assert_eq!(
            s6_bad.get("passed").and_then(JsonValue::as_bool),
            Some(false)
        );

        // 7. MultiRep JSON splicing + ArcStar LP64 vs BE32 lowering
        let s7 = call(
            &mut rt,
            r#"{"op":"multirep_and_arcstar","tick":7500,"snake_case":false,"allow_raw":true,"device_id":42,"sample_bytes":1048576,"cpu_pct":37}"#,
        );
        assert_eq!(
            s7.get("abi_hash_match").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert!(s7.get("subtrees_reused").unwrap().as_str().is_none());

        // 8. Zero-serde CutTransitionWitness + scoped encrypted hard locality
        let s8_app = call(
            &mut rt,
            r#"{"op":"zk_and_padb","action":"append","role":"public-only"}"#,
        );
        assert_eq!(
            s8_app.get("guest_passed").and_then(JsonValue::as_bool),
            Some(true)
        );
        let s8_ow = call(
            &mut rt,
            r#"{"op":"zk_and_padb","action":"try_overwrite","role":"public-only"}"#,
        );
        assert_eq!(
            s8_ow.get("guest_passed").and_then(JsonValue::as_bool),
            Some(false)
        );
        let s8_shred = call(
            &mut rt,
            r#"{"op":"zk_and_padb","action":"padb_shred","role":"admin-vault"}"#,
        );
        assert_eq!(
            s8_shred.get("pub_proof_ok").and_then(JsonValue::as_bool),
            Some(true)
        );
    }

    #[test]
    fn sharing_scale_tree_topology_and_provenance_invariants() {
        let as_u64 = |v: &JsonValue| match v {
            JsonValue::Number(s) => s.parse::<u64>().ok(),
            _ => None,
        };
        let mut rt = TourRuntime::new();
        let cases = [
            (16, 1, 1, "branching", false),
            (16, 32, 16, "scattered", false),
            (64, 32, 8, "convergent", false),
            (64, 64, 4, "branching", false),
            (256, 32, 19, "branching", true),
            (256, 32, 12, "beam", true),
            (256, 32, 64, "beam", true),
            (256, 32, 100, "beam", true),
            (64, 8, 25, "beam", true),
            (64, 1, 6, "beam", true),
            (64, 64, 8, "localized", true),
        ];
        for (w, c, s, pat, auth) in cases {
            let req = format!(
                r#"{{"op":"sharing_scale","world_size":{w},"cohort_size":{c},"steps":{s},"pattern":"{pat}","auth_sync":{auth},"alg":"blake3"}}"#
            );
            let out: JsonValue = parse_json_value(rt.handle_json(&req).as_bytes()).unwrap();
            assert_eq!(out.get("ok").and_then(JsonValue::as_bool), Some(true));
            let data = out.get("data").unwrap();
            assert_eq!(as_u64(data.get("steps").unwrap()), Some(s as u64));
            let nodes = data.get("nodes").unwrap().as_array().unwrap();
            assert!(!nodes.is_empty());

            let ids: HashSet<u64> = nodes
                .iter()
                .map(|n| as_u64(n.get("id").unwrap()).unwrap())
                .collect();
            assert_eq!(
                ids.len(),
                nodes.len(),
                "duplicate node ids for {pat} {w}/{c}/{s}"
            );

            for n in nodes {
                let step = as_u64(n.get("step").unwrap()).unwrap() as usize;
                let grid = n.get("grid").unwrap().as_str().unwrap();
                assert_eq!(
                    grid.len(),
                    w,
                    "missing or wrong-length grid at step {step} for {pat} {w}/{c}/{s}"
                );
                if step > 0 {
                    let pid = n
                        .get("parent_id")
                        .and_then(as_u64)
                        .expect("non-root node must have a valid parent_id in visible tree");
                    assert!(
                        ids.contains(&pid),
                        "orphan parent_id {pid} for {pat} {w}/{c}/{s}"
                    );
                }
            }
            let step_stats = data.get("step_stats").unwrap().as_array().unwrap();
            assert_eq!(
                step_stats.len(),
                s + 1,
                "step_stats must have s+1 entries for {pat} {w}/{c}/{s}"
            );
            let mut prev_snaps = 0u64;
            for (idx, st) in step_stats.iter().enumerate() {
                assert_eq!(as_u64(st.get("step").unwrap()), Some(idx as u64));
                let snaps = as_u64(st.get("retained_snapshots").unwrap()).unwrap();
                assert!(
                    snaps > prev_snaps,
                    "retained_snapshots must grow strictly at step {idx}"
                );
                let hot_grid = st.get("hot_grid").unwrap().as_str().unwrap();
                assert_eq!(
                    hot_grid.len(),
                    w,
                    "hot_grid length must equal world_size at step {idx}"
                );
                let hot_ram = as_u64(st.get("hot_ram_bytes").unwrap()).unwrap();
                let live_b = as_u64(st.get("live_frontier_bytes").unwrap()).unwrap();
                let total_b = as_u64(st.get("protoarc_total_bytes").unwrap()).unwrap();
                assert!(
                    hot_ram <= live_b && live_b <= total_b,
                    "hot_ram ({hot_ram}) <= live ({live_b}) <= total ({total_b}) failed at step {idx}"
                );
                prev_snaps = snaps;
            }
            let epochs = data.get("epochs").unwrap().as_array().unwrap();
            assert!(!epochs.is_empty(), "epochs must be non-empty");
            assert_eq!(
                as_u64(epochs.first().unwrap().get("start_step").unwrap()),
                Some(1)
            );
            assert_eq!(
                as_u64(epochs.last().unwrap().get("end_step").unwrap()),
                Some(s as u64)
            );
            if s == 64 {
                assert_eq!(
                    epochs.len(),
                    4,
                    "64-step run must split cleanly into 4 16-tick epochs"
                );
            }
            if s == 100 {
                assert_eq!(
                    epochs.len(),
                    5,
                    "100-step run must split cleanly into 5 20-tick epochs"
                );
            }
            if w > c && s >= 4 {
                let dehyd = as_u64(data.get("dehydrated_regions_cum").unwrap()).unwrap();
                assert!(
                    dehyd > 0,
                    "HydrationDemand must dehydrate unleased regions for {pat} {w}/{c}/{s}"
                );
                let hot_r = as_u64(data.get("hot_regions").unwrap()).unwrap();
                assert!(
                    (hot_r as usize) < w,
                    "expected partial hydration ({hot_r} < {w}) for {pat} {w}/{c}/{s}"
                );
            }
            assert_eq!(
                as_u64(
                    step_stats
                        .last()
                        .unwrap()
                        .get("retained_snapshots")
                        .unwrap()
                ),
                as_u64(data.get("retained_snapshots").unwrap())
            );
            assert_eq!(
                as_u64(
                    step_stats
                        .last()
                        .unwrap()
                        .get("protoarc_total_bytes")
                        .unwrap()
                ),
                as_u64(data.get("protoarc_total_bytes").unwrap())
            );

            if pat == "beam" && c >= 8 && s >= 12 {
                let pruned = as_u64(data.get("score_pruned_cum").unwrap()).unwrap();
                let conflicts = as_u64(data.get("conflict_pruned_cum").unwrap()).unwrap();
                let rebased = as_u64(data.get("rebased_cum").unwrap()).unwrap();
                let reclaim = as_u64(data.get("pruned_reclaimable_bytes").unwrap()).unwrap();
                assert!(pruned > 0, "beam search must score-prune weak beams");
                assert!(
                    conflicts > 0,
                    "beam search with auth_sync must prune conflicting beams"
                );
                assert!(
                    rebased > 0,
                    "beam search with auth_sync must rebase non-conflicting futures"
                );
                assert!(
                    reclaim > 0,
                    "beam search must report reclaimable bytes from pruned/historical branches"
                );
            }
            if (pat == "branching" && c >= 32 && s >= 19) || (pat == "beam" && c >= 32 && s >= 12) {
                let dedup = as_u64(data.get("cross_timeline_dedup_blocks").unwrap()).unwrap();
                assert!(
                    dedup > 0,
                    "{pat} should organically produce cross-timeline content-dedup blocks"
                );
            }
            if pat == "convergent" && c >= 2 {
                let dedup = as_u64(data.get("cross_timeline_dedup_blocks").unwrap()).unwrap();
                assert!(
                    dedup > 0,
                    "convergent should produce cross-timeline dedup blocks"
                );
            }
        }
    }
}
