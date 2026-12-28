// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Track 6: Structured-State Live Beam Search (8-Arm Memory/Compute Pareto, Strict Pre-Deadline
//! Horizon, and Fixed-Horizon Width-vs-Quality Scaling across W = 1..4,096).
//!
//! Compares eight matched representations executing identical 32-market execution & 16-scenario
//! historical cross-margin Value-at-Risk (VaR) arithmetic (bit-identical top-1 scores and full
//! 4,096-branch frontier checksums verified across all eight arms):
//! 1. `Flat Clone Retained`: Deep struct clone per candidate (`O(W * D)` transitions, `O(W * |S|)` RAM).
//! 2. `Stateless Prefix Replay`: Action log from root with `O(dirty)` zero-copy scalar scratch reset
//!    (`O(W * D^2)` transitions, `< 3 MiB` RAM).
//! 3. `Checkpointed Replay (k=8)`: Retains a full venue snapshot every `k = 8` steps and replays
//!    `0..7` trailing actions from the nearest checkpoint (`O(W * D * k / 2)` transitions).
//! 4. `Opaque Record HAMT (rpds)`: Persistent map of opaque serialized market records (`1/32` copy).
//! 5. `Hand-Written Arc-History HAMT`: Bespoke vertical overlay (`rpds` map of hand-written structs
//!    manually wrapping `book_history: Arc<[u8]>` behind its own reference-counted slice).
//! 6. `ProtoArc Compiled COW`: Zero-effort schema-generated persistent COW (`TypedNodeRef` +
//!    `PersistentMap` + `Bytes`, zero hashing).
//! 7. `ProtoArc Hybrid (COW + PARC3 k=8)`: Runs `Compiled COW` during transient search steps and
//!    promotes/commits all 4,096 surviving winners to canonical SHA-256 `PARC3` `Radix16V1` Cuts +
//!    `IndexingProfile::beam_explorer` regional cache every `k = 8` generations and at terminal depth.
//! 8. `ProtoArc Dynamic Committed Cut`: Full descriptor-interpreted `ProtoNode` + `Radix16V1` +
//!    SHA-256 `PARC3` Cut commitment at every generation barrier.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use protoarc::{
    DerivedCache, FieldDiff, FieldEdit, FieldPath, FieldValue, IndexingProfile, MapKey, MapScheme,
    MerkleMap, NodeRef, PathStep, ProtoArc, ProtoNode, RedactionMode, RegionMask, Scalar,
    Sha256Alg, TypedNodeRef,
};
use protoarc_tree::PersistentMap;
use rpds::HashTrieMapSync;
use serde::Serialize;

use crate::{live_heap_bytes, peak_heap_bytes, reset_peak_heap};

const NUM_MARKETS: usize = 32;
const NUM_LEVELS: usize = 8;
const VAR_SCENARIOS: usize = 16;
const BRANCH_FACTOR: usize = 2;
const WORKER_THREADS: usize = 16;
const CHECKPOINT_STRIDE: usize = 8;
const SIZE_SWEEP_REPS: usize = 5;

#[derive(Clone, Debug, Serialize)]
pub struct BeamSweepRow {
    pub track: &'static str,
    pub sweep: &'static str,
    pub strategy: &'static str,
    pub width: usize,
    pub depth: usize,
    pub state_kib: usize,
    pub threads: usize,
    pub reps: usize,
    pub transitions_executed: u64,
    pub wall_ms: f64,
    pub wall_iqr_ms: f64,
    pub wall_min_ms: f64,
    pub wall_max_ms: f64,
    pub us_per_frontier_step: f64,
    pub retained_live_mib: f64,
    pub peak_heap_delta_mib: f64,
    pub best_score: i64,
    pub top_w_checksum: u64,
    pub parity_ok: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct BeamDeadlineRow {
    pub track: &'static str,
    pub strategy: &'static str,
    pub width: usize,
    pub max_depth: usize,
    pub state_kib: usize,
    pub budget_ms: u64,
    pub mem_cap_mib: f64,
    pub within_mem_cap: bool,
    pub depth_reached: usize,
    pub transitions_completed: u64,
    pub completed_elapsed_ms: f64,
    pub retained_live_mib: f64,
    pub peak_heap_delta_mib: f64,
    pub cumulative_score_at_depth: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct BeamWidthQualityRow {
    pub track: &'static str,
    pub mode: &'static str,
    pub width: usize,
    pub terminal_depth: usize,
    pub transitions_executed: u64,
    pub wall_ms: f64,
    pub retained_live_mib: f64,
    pub terminal_best_score: i64,
    pub pct_of_w4096_gain: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct BeamReport {
    pub depth_rows: Vec<BeamSweepRow>,
    pub size_rows: Vec<BeamSweepRow>,
    pub deadline_rows: Vec<BeamDeadlineRow>,
    pub width_quality_rows: Vec<BeamWidthQualityRow>,
}

#[derive(Clone, Copy)]
struct StepAction {
    market: u8,
    level: u8,
    signed_lots: i16,
}

#[derive(Clone)]
struct FlatMarketBook {
    market_id: u64,
    mid_price_bps: i64,
    net_inventory: i64,
    realized_pnl: i64,
    book_history: Vec<u8>,
    levels: [i64; NUM_LEVELS],
}

#[derive(Clone)]
struct FlatVenueState {
    markets: Vec<FlatMarketBook>,
    cash_balance: i64,
    var_exposure: i64,
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn make_history_slab(market_id: u64, slab_bytes: usize) -> Vec<u8> {
    let len = slab_bytes.max(64);
    let mut out = vec![0u8; len];
    let mut s = splitmix64(market_id ^ 0x517C_C1B7_2722_0A95);
    for chunk in out.as_chunks_mut::<8>().0 {
        s = splitmix64(s);
        *chunk = s.to_le_bytes();
    }
    out
}

fn build_initial_flat(total_state_kib: usize) -> FlatVenueState {
    let total_bytes = total_state_kib * 1024;
    let per_market_slab = (total_bytes / NUM_MARKETS).saturating_sub(96).max(64);
    let mut markets = Vec::with_capacity(NUM_MARKETS);
    for m in 0..NUM_MARKETS as u64 {
        let mut levels = [0i64; NUM_LEVELS];
        for (l, slot) in levels.iter_mut().enumerate() {
            *slot = 120 + ((m as i64 * 17 + l as i64 * 13) % 90);
        }
        markets.push(FlatMarketBook {
            market_id: m,
            mid_price_bps: 10_000 + (m as i64) * 250,
            net_inventory: 0,
            realized_pnl: 0,
            book_history: make_history_slab(m, per_market_slab),
            levels,
        });
    }
    FlatVenueState {
        markets,
        cash_balance: 1_000_000,
        var_exposure: 0,
    }
}

#[inline]
fn choose_action(path_sig: u64, depth: usize, branch_idx: usize) -> StepAction {
    let h = splitmix64(
        path_sig
            ^ ((depth as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
            ^ ((branch_idx as u64).wrapping_mul(0xD1B5_4A32_D192_ED03)),
    );
    let market = (h % NUM_MARKETS as u64) as u8;
    let level = ((h >> 8) % NUM_LEVELS as u64) as u8;
    let mag = 1 + (((h >> 16) % 7) as i16);
    let sign = if ((h >> 24) & 1) == 0 { 1 } else { -1 };
    StepAction {
        market,
        level,
        signed_lots: sign * mag,
    }
}

#[inline]
fn next_path_sig(prev_sig: u64, action: StepAction, depth: usize) -> u64 {
    let packed = ((action.market as u64) << 24)
        | ((action.level as u64) << 16)
        | ((action.signed_lots as u16) as u64);
    splitmix64(prev_sig ^ packed ^ ((depth as u64) << 40))
}

#[inline]
fn accumulate_market_scenarios(
    inv: i64,
    history: &[u8],
    depth: usize,
    scenario_pnl: &mut [i64; VAR_SCENARIOS],
) {
    let words = (history.len() / 8).max(1);
    let base = (depth.wrapping_mul(11)) % words;
    for (sc, acc) in scenario_pnl.iter_mut().enumerate() {
        let w_idx = (base + sc.wrapping_mul(7)) % words;
        let off = w_idx * 8;
        let raw = u64::from_le_bytes(history[off..off + 8].try_into().unwrap());
        let shock_bps = ((raw >> 55) as i64) - 256;
        let carry = ((raw & 0x3F) as i64) - 31;
        *acc += inv * shock_bps + carry;
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn compute_local_fill(
    mid_price_bps: i64,
    net_inventory: i64,
    realized_pnl: i64,
    book_history: &[u8],
    levels: &[i64; NUM_LEVELS],
    cash_balance: i64,
    action: StepAction,
    depth: usize,
) -> (i64, i64, i64, i64, i64) {
    let lvl_idx = action.level as usize;
    let resting = levels[lvl_idx].max(1);
    let lots = action.signed_lots as i64;

    let words = (book_history.len() / 8).max(1);
    let mut vol_acc: u64 = 0;
    let base_idx = (depth.wrapping_mul(13) ^ (lvl_idx * 7)) % words;
    for s in 0..16usize {
        let w_idx = (base_idx + s.wrapping_mul(17)) % words;
        let off = w_idx * 8;
        let word = u64::from_le_bytes(book_history[off..off + 8].try_into().unwrap());
        vol_acc = vol_acc
            .wrapping_add(word.rotate_left((s & 31) as u32))
            .wrapping_mul(0x9E37_79B1);
    }
    let regime_drift = ((vol_acc >> 52) as i64) - 2048;
    let depth_sum: i64 = levels.iter().sum::<i64>().max(1);

    let impact_bps = (lots * lots.abs() * 48) / resting + (lots * 120) / depth_sum;
    let exec_price = (mid_price_bps + (lvl_idx as i64 - 4) * 6 + impact_bps).max(500);
    let next_mid = (mid_price_bps + impact_bps / 2 + regime_drift / 128).clamp(2_000, 50_000);

    let next_inv = net_inventory + lots;
    let step_pnl = net_inventory * (next_mid - mid_price_bps) + lots * (next_mid - exec_price)
        - (lots.abs() * 3);
    let next_realized_pnl = realized_pnl + step_pnl;
    let next_level_qty = (resting - lots.abs() / 2 + ((vol_acc >> 60) as i64)).clamp(15, 500);
    let next_cash = cash_balance - lots * exec_price;

    (
        next_mid,
        next_inv,
        next_realized_pnl,
        next_level_qty,
        next_cash,
    )
}

#[inline]
fn finalize_var_and_score(
    next_cash: i64,
    total_realized_pnl: i64,
    scenario_pnl: &[i64; VAR_SCENARIOS],
) -> (i64, i64) {
    let worst_loss = scenario_pnl.iter().copied().min().unwrap_or(0).min(0).abs();
    let score = next_cash + total_realized_pnl * 16 - worst_loss * 6;
    (worst_loss, score)
}

fn select_top_w_indices<T, F>(candidates: &[T], width: usize, key_fn: F) -> Vec<usize>
where
    F: Fn(&T) -> (i64, u64),
{
    let mut order: Vec<(i64, u64, usize)> = candidates
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            let (score, sig) = key_fn(c);
            (score, sig, idx)
        })
        .collect();
    order.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    order.truncate(width);
    order.into_iter().map(|(_, _, idx)| idx).collect()
}

fn checksum_frontier<T, F>(frontier: &[T], key_fn: F) -> u64
where
    F: Fn(&T) -> (i64, u64),
{
    let mut acc = 0xCBF2_9CE4_8422_2325u64;
    for item in frontier {
        let (score, sig) = key_fn(item);
        acc ^= (score as u64).wrapping_mul(0x1000_0000_01B3) ^ sig;
        acc = acc.rotate_left(13).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    acc
}

fn aggregate_reps<F>(reps: usize, mut run_once: F) -> BeamSweepRow
where
    F: FnMut() -> BeamSweepRow,
{
    let mut samples = Vec::with_capacity(reps);
    for _ in 0..reps {
        samples.push(run_once());
    }
    samples.sort_by(|a, b| a.wall_ms.partial_cmp(&b.wall_ms).unwrap());
    let mid = reps / 2;
    let q1 = samples[reps / 4].wall_ms;
    let q3 = samples[(3 * reps) / 4].wall_ms;
    let min_ms = samples[0].wall_ms;
    let max_ms = samples[reps - 1].wall_ms;
    let mut med = samples[mid].clone();
    med.reps = reps;
    med.wall_iqr_ms = (q3 - q1).max(0.0);
    med.wall_min_ms = min_ms;
    med.wall_max_ms = max_ms;
    med.us_per_frontier_step = (med.wall_ms * 1e3) / med.depth.max(1) as f64;
    med
}

#[derive(Clone, Copy)]
struct DeadlineSnap {
    depth: usize,
    transitions: u64,
    elapsed_ms: f64,
    retained_mib: f64,
    peak_mib: f64,
    best_score: i64,
}

// ── Arm 1: Flat Clone Retained ───────────────────────────────────────────────

#[derive(Clone)]
struct FlatBeamNode {
    state: FlatVenueState,
    total_pnl: i64,
    score: i64,
    sig: u64,
}

fn apply_flat_mut(
    st: &mut FlatVenueState,
    total_pnl: &mut i64,
    action: StepAction,
    depth: usize,
) -> i64 {
    let m_idx = action.market as usize;
    let prev_pnl = st.markets[m_idx].realized_pnl;
    {
        let m = &mut st.markets[m_idx];
        let (n_mid, n_inv, n_pnl, n_lvl, n_cash) = compute_local_fill(
            m.mid_price_bps,
            m.net_inventory,
            m.realized_pnl,
            &m.book_history,
            &m.levels,
            st.cash_balance,
            action,
            depth,
        );
        m.mid_price_bps = n_mid;
        m.net_inventory = n_inv;
        m.realized_pnl = n_pnl;
        m.levels[action.level as usize] = n_lvl;
        st.cash_balance = n_cash;
        *total_pnl += n_pnl - prev_pnl;
    }

    let mut scenarios = [0i64; VAR_SCENARIOS];
    for m in &st.markets {
        accumulate_market_scenarios(m.net_inventory, &m.book_history, depth, &mut scenarios);
    }
    let (var_loss, score) = finalize_var_and_score(st.cash_balance, *total_pnl, &scenarios);
    st.var_exposure = var_loss;
    score
}

fn run_flat_clone_once(
    sweep: &'static str,
    width: usize,
    depth: usize,
    state_kib: usize,
    budget: Option<Duration>,
) -> (BeamSweepRow, DeadlineSnap) {
    let base = build_initial_flat(state_kib);
    let h0 = reset_peak_heap();
    let t0 = Instant::now();

    let mut frontier = vec![FlatBeamNode {
        state: base,
        total_pnl: 0,
        score: 1_000_000,
        sig: 1,
    }];
    let mut transitions = 0u64;
    let mut completed_depth = 0usize;
    let mut last_in_budget = DeadlineSnap {
        depth: 0,
        transitions: 0,
        elapsed_ms: 0.0,
        retained_mib: 0.0,
        peak_mib: 0.0,
        best_score: 1_000_000,
    };

    for d in 0..depth {
        let chunk_len = frontier.len().div_ceil(WORKER_THREADS).max(1);
        let children_chunks: Vec<Vec<FlatBeamNode>> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for slice in frontier.chunks(chunk_len) {
                handles.push(s.spawn(move || {
                    let mut out = Vec::with_capacity(slice.len() * BRANCH_FACTOR);
                    for parent in slice {
                        for b in 0..BRANCH_FACTOR {
                            let act = choose_action(parent.sig, d, b);
                            let mut child_state = parent.state.clone();
                            let mut child_pnl = parent.total_pnl;
                            let score = apply_flat_mut(&mut child_state, &mut child_pnl, act, d);
                            let sig = next_path_sig(parent.sig, act, d);
                            out.push(FlatBeamNode {
                                state: child_state,
                                total_pnl: child_pnl,
                                score,
                                sig,
                            });
                        }
                    }
                    out
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut candidates = Vec::with_capacity(frontier.len() * BRANCH_FACTOR);
        for mut c in children_chunks {
            candidates.append(&mut c);
        }
        transitions += candidates.len() as u64;
        let keep = select_top_w_indices(&candidates, width, |n| (n.score, n.sig));
        let mut slots: Vec<Option<FlatBeamNode>> = candidates.into_iter().map(Some).collect();
        frontier = keep
            .into_iter()
            .map(|idx| slots[idx].take().unwrap())
            .collect();
        completed_depth = d + 1;

        let el = t0.elapsed();
        if let Some(lim) = budget {
            if el <= lim {
                last_in_budget = DeadlineSnap {
                    depth: completed_depth,
                    transitions,
                    elapsed_ms: el.as_secs_f64() * 1e3,
                    retained_mib: (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    peak_mib: (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    best_score: frontier[0].score,
                };
            } else {
                break;
            }
        }
    }

    let wall_ms = t0.elapsed().as_secs_f64() * 1e3;
    let retained_mib = (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let peak_mib = (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let best_score = frontier[0].score;
    let csum = checksum_frontier(&frontier, |n| (n.score, n.sig));
    black_box(&frontier);

    (
        BeamSweepRow {
            track: "beam_structured_state",
            sweep,
            strategy: "Flat Clone Retained",
            width,
            depth: completed_depth,
            state_kib,
            threads: WORKER_THREADS,
            reps: 1,
            transitions_executed: transitions,
            wall_ms,
            wall_iqr_ms: 0.0,
            wall_min_ms: wall_ms,
            wall_max_ms: wall_ms,
            us_per_frontier_step: (wall_ms * 1e3) / completed_depth.max(1) as f64,
            retained_live_mib: retained_mib,
            peak_heap_delta_mib: peak_mib,
            best_score,
            top_w_checksum: csum,
            parity_ok: true,
        },
        last_in_budget,
    )
}

// ── Arm 2: Stateless Prefix Replay (O(dirty) scratch reset, zero buffer clone) ──

#[derive(Clone)]
struct ReplayTranscript {
    actions: Vec<StepAction>,
    score: i64,
    sig: u64,
}

#[derive(Clone, Copy)]
struct MarketDynamic {
    mid_price_bps: i64,
    net_inventory: i64,
    realized_pnl: i64,
    levels: [i64; NUM_LEVELS],
}

fn run_prefix_replay_once(
    sweep: &'static str,
    width: usize,
    depth: usize,
    state_kib: usize,
    budget: Option<Duration>,
    expected: Option<(i64, u64)>,
) -> (BeamSweepRow, DeadlineSnap) {
    let base = Arc::new(build_initial_flat(state_kib));
    let base_dyn: [MarketDynamic; NUM_MARKETS] = std::array::from_fn(|m| MarketDynamic {
        mid_price_bps: base.markets[m].mid_price_bps,
        net_inventory: base.markets[m].net_inventory,
        realized_pnl: base.markets[m].realized_pnl,
        levels: base.markets[m].levels,
    });

    let h0 = reset_peak_heap();
    let t0 = Instant::now();

    let mut frontier = vec![ReplayTranscript {
        actions: Vec::new(),
        score: 1_000_000,
        sig: 1,
    }];
    let mut transitions = 0u64;
    let mut completed_depth = 0usize;
    let mut last_in_budget = DeadlineSnap {
        depth: 0,
        transitions: 0,
        elapsed_ms: 0.0,
        retained_mib: 0.0,
        peak_mib: 0.0,
        best_score: 1_000_000,
    };

    for d in 0..depth {
        let chunk_len = frontier.len().div_ceil(WORKER_THREADS).max(1);
        let base_ref = &base;
        let children_chunks: Vec<(Vec<ReplayTranscript>, u64)> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for slice in frontier.chunks(chunk_len) {
                handles.push(s.spawn(move || {
                    let mut scratch = base_dyn;
                    let mut local_transitions = 0u64;
                    let mut out = Vec::with_capacity(slice.len() * BRANCH_FACTOR);

                    for parent in slice {
                        for b in 0..BRANCH_FACTOR {
                            let next_act = choose_action(parent.sig, d, b);
                            let mut actions = Vec::with_capacity(d + 1);
                            actions.extend_from_slice(&parent.actions);
                            actions.push(next_act);

                            let mut cash = base_ref.cash_balance;
                            let mut total_pnl = 0i64;
                            let mut score = 1_000_000i64;
                            let mut dirty_mask: u32 = 0;

                            for (step_idx, &act) in actions.iter().enumerate() {
                                let m_idx = act.market as usize;
                                dirty_mask |= 1u32 << m_idx;
                                let prev_pnl = scratch[m_idx].realized_pnl;
                                let md = &mut scratch[m_idx];
                                let (n_mid, n_inv, n_pnl, n_lvl, n_cash) = compute_local_fill(
                                    md.mid_price_bps,
                                    md.net_inventory,
                                    md.realized_pnl,
                                    &base_ref.markets[m_idx].book_history,
                                    &md.levels,
                                    cash,
                                    act,
                                    step_idx,
                                );
                                md.mid_price_bps = n_mid;
                                md.net_inventory = n_inv;
                                md.realized_pnl = n_pnl;
                                md.levels[act.level as usize] = n_lvl;
                                cash = n_cash;
                                total_pnl += n_pnl - prev_pnl;

                                let mut scenarios = [0i64; VAR_SCENARIOS];
                                for m in 0..NUM_MARKETS {
                                    accumulate_market_scenarios(
                                        scratch[m].net_inventory,
                                        &base_ref.markets[m].book_history,
                                        step_idx,
                                        &mut scenarios,
                                    );
                                }
                                let (_, step_score) =
                                    finalize_var_and_score(cash, total_pnl, &scenarios);
                                score = step_score;
                            }
                            local_transitions += actions.len() as u64;

                            let mut dm = dirty_mask;
                            while dm != 0 {
                                let m_idx = dm.trailing_zeros() as usize;
                                scratch[m_idx] = base_dyn[m_idx];
                                dm &= dm - 1;
                            }

                            let sig = next_path_sig(parent.sig, next_act, d);
                            out.push(ReplayTranscript {
                                actions,
                                score,
                                sig,
                            });
                        }
                    }
                    (out, local_transitions)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut candidates = Vec::with_capacity(frontier.len() * BRANCH_FACTOR);
        for (mut c, tr) in children_chunks {
            transitions += tr;
            candidates.append(&mut c);
        }
        let keep = select_top_w_indices(&candidates, width, |n| (n.score, n.sig));
        let mut slots: Vec<Option<ReplayTranscript>> = candidates.into_iter().map(Some).collect();
        frontier = keep
            .into_iter()
            .map(|idx| slots[idx].take().unwrap())
            .collect();
        completed_depth = d + 1;

        let el = t0.elapsed();
        if let Some(lim) = budget {
            if el <= lim {
                last_in_budget = DeadlineSnap {
                    depth: completed_depth,
                    transitions,
                    elapsed_ms: el.as_secs_f64() * 1e3,
                    retained_mib: (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    peak_mib: (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    best_score: frontier[0].score,
                };
            } else {
                break;
            }
        }
    }

    let wall_ms = t0.elapsed().as_secs_f64() * 1e3;
    let retained_mib = (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let peak_mib = (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let best_score = frontier[0].score;
    let csum = checksum_frontier(&frontier, |n| (n.score, n.sig));
    let parity_ok = expected.is_none_or(|(eb, ec)| eb == best_score && ec == csum);
    black_box(&frontier);

    (
        BeamSweepRow {
            track: "beam_structured_state",
            sweep,
            strategy: "Stateless Prefix Replay",
            width,
            depth: completed_depth,
            state_kib,
            threads: WORKER_THREADS,
            reps: 1,
            transitions_executed: transitions,
            wall_ms,
            wall_iqr_ms: 0.0,
            wall_min_ms: wall_ms,
            wall_max_ms: wall_ms,
            us_per_frontier_step: (wall_ms * 1e3) / completed_depth.max(1) as f64,
            retained_live_mib: retained_mib,
            peak_heap_delta_mib: peak_mib,
            best_score,
            top_w_checksum: csum,
            parity_ok,
        },
        last_in_budget,
    )
}

// ── Arm 3: Checkpointed Replay (k = 8 steps; full FlatVenueState snapshot every 8 rounds) ──

#[derive(Clone)]
struct CheckpointedNode {
    checkpoint_state: Arc<FlatVenueState>,
    checkpoint_depth: usize,
    checkpoint_pnl: i64,
    tail_actions: Vec<StepAction>,
    score: i64,
    sig: u64,
}

fn run_checkpointed_replay_once(
    sweep: &'static str,
    width: usize,
    depth: usize,
    state_kib: usize,
    budget: Option<Duration>,
    expected: Option<(i64, u64)>,
) -> (BeamSweepRow, DeadlineSnap) {
    let base = Arc::new(build_initial_flat(state_kib));
    let h0 = reset_peak_heap();
    let t0 = Instant::now();

    let mut frontier = vec![CheckpointedNode {
        checkpoint_state: Arc::clone(&base),
        checkpoint_depth: 0,
        checkpoint_pnl: 0,
        tail_actions: Vec::new(),
        score: 1_000_000,
        sig: 1,
    }];
    let mut transitions = 0u64;
    let mut completed_depth = 0usize;
    let mut last_in_budget = DeadlineSnap {
        depth: 0,
        transitions: 0,
        elapsed_ms: 0.0,
        retained_mib: 0.0,
        peak_mib: 0.0,
        best_score: 1_000_000,
    };

    for d in 0..depth {
        let make_checkpoint = (d + 1).is_multiple_of(CHECKPOINT_STRIDE);
        let chunk_len = frontier.len().div_ceil(WORKER_THREADS).max(1);
        let children_chunks: Vec<(Vec<CheckpointedNode>, u64)> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for slice in frontier.chunks(chunk_len) {
                handles.push(s.spawn(move || {
                    let mut local_transitions = 0u64;
                    let mut out = Vec::with_capacity(slice.len() * BRANCH_FACTOR);

                    for parent in slice {
                        let cp = &parent.checkpoint_state;
                        let cp_dyn: [MarketDynamic; NUM_MARKETS] =
                            std::array::from_fn(|m| MarketDynamic {
                                mid_price_bps: cp.markets[m].mid_price_bps,
                                net_inventory: cp.markets[m].net_inventory,
                                realized_pnl: cp.markets[m].realized_pnl,
                                levels: cp.markets[m].levels,
                            });
                        let mut scratch = cp_dyn;

                        for b in 0..BRANCH_FACTOR {
                            let next_act = choose_action(parent.sig, d, b);
                            let mut tail = Vec::with_capacity(parent.tail_actions.len() + 1);
                            tail.extend_from_slice(&parent.tail_actions);
                            tail.push(next_act);

                            let mut cash = cp.cash_balance;
                            let mut total_pnl = parent.checkpoint_pnl;
                            let mut var_loss_last = cp.var_exposure;
                            let mut score = parent.score;
                            let mut dirty_mask: u32 = 0;

                            for (offset, &act) in tail.iter().enumerate() {
                                let step_idx = parent.checkpoint_depth + offset;
                                let m_idx = act.market as usize;
                                dirty_mask |= 1u32 << m_idx;
                                let prev_pnl = scratch[m_idx].realized_pnl;
                                let md = &mut scratch[m_idx];
                                let (n_mid, n_inv, n_pnl, n_lvl, n_cash) = compute_local_fill(
                                    md.mid_price_bps,
                                    md.net_inventory,
                                    md.realized_pnl,
                                    &cp.markets[m_idx].book_history,
                                    &md.levels,
                                    cash,
                                    act,
                                    step_idx,
                                );
                                md.mid_price_bps = n_mid;
                                md.net_inventory = n_inv;
                                md.realized_pnl = n_pnl;
                                md.levels[act.level as usize] = n_lvl;
                                cash = n_cash;
                                total_pnl += n_pnl - prev_pnl;

                                let mut scenarios = [0i64; VAR_SCENARIOS];
                                for m in 0..NUM_MARKETS {
                                    accumulate_market_scenarios(
                                        scratch[m].net_inventory,
                                        &cp.markets[m].book_history,
                                        step_idx,
                                        &mut scenarios,
                                    );
                                }
                                let (vl, step_score) =
                                    finalize_var_and_score(cash, total_pnl, &scenarios);
                                var_loss_last = vl;
                                score = step_score;
                            }
                            local_transitions += tail.len() as u64;
                            let sig = next_path_sig(parent.sig, next_act, d);

                            let node = if make_checkpoint {
                                // Materialize full structured checkpoint every k=8 steps.
                                let mut snap = (**cp).clone();
                                snap.cash_balance = cash;
                                snap.var_exposure = var_loss_last;
                                for m in 0..NUM_MARKETS {
                                    snap.markets[m].mid_price_bps = scratch[m].mid_price_bps;
                                    snap.markets[m].net_inventory = scratch[m].net_inventory;
                                    snap.markets[m].realized_pnl = scratch[m].realized_pnl;
                                    snap.markets[m].levels = scratch[m].levels;
                                }
                                CheckpointedNode {
                                    checkpoint_state: Arc::new(snap),
                                    checkpoint_depth: d + 1,
                                    checkpoint_pnl: total_pnl,
                                    tail_actions: Vec::new(),
                                    score,
                                    sig,
                                }
                            } else {
                                CheckpointedNode {
                                    checkpoint_state: Arc::clone(cp),
                                    checkpoint_depth: parent.checkpoint_depth,
                                    checkpoint_pnl: parent.checkpoint_pnl,
                                    tail_actions: tail,
                                    score,
                                    sig,
                                }
                            };

                            let mut dm = dirty_mask;
                            while dm != 0 {
                                let m_idx = dm.trailing_zeros() as usize;
                                scratch[m_idx] = cp_dyn[m_idx];
                                dm &= dm - 1;
                            }
                            out.push(node);
                        }
                    }
                    (out, local_transitions)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut candidates = Vec::with_capacity(frontier.len() * BRANCH_FACTOR);
        for (mut c, tr) in children_chunks {
            transitions += tr;
            candidates.append(&mut c);
        }
        let keep = select_top_w_indices(&candidates, width, |n| (n.score, n.sig));
        let mut slots: Vec<Option<CheckpointedNode>> = candidates.into_iter().map(Some).collect();
        frontier = keep
            .into_iter()
            .map(|idx| slots[idx].take().unwrap())
            .collect();
        completed_depth = d + 1;

        let el = t0.elapsed();
        if let Some(lim) = budget {
            if el <= lim {
                last_in_budget = DeadlineSnap {
                    depth: completed_depth,
                    transitions,
                    elapsed_ms: el.as_secs_f64() * 1e3,
                    retained_mib: (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    peak_mib: (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    best_score: frontier[0].score,
                };
            } else {
                break;
            }
        }
    }

    let wall_ms = t0.elapsed().as_secs_f64() * 1e3;
    let retained_mib = (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let peak_mib = (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let best_score = frontier[0].score;
    let csum = checksum_frontier(&frontier, |n| (n.score, n.sig));
    let parity_ok = expected.is_none_or(|(eb, ec)| eb == best_score && ec == csum);
    black_box(&frontier);

    (
        BeamSweepRow {
            track: "beam_structured_state",
            sweep,
            strategy: "Checkpointed Replay (k=8)",
            width,
            depth: completed_depth,
            state_kib,
            threads: WORKER_THREADS,
            reps: 1,
            transitions_executed: transitions,
            wall_ms,
            wall_iqr_ms: 0.0,
            wall_min_ms: wall_ms,
            wall_max_ms: wall_ms,
            us_per_frontier_step: (wall_ms * 1e3) / completed_depth.max(1) as f64,
            retained_live_mib: retained_mib,
            peak_heap_delta_mib: peak_mib,
            best_score,
            top_w_checksum: csum,
            parity_ok,
        },
        last_in_budget,
    )
}

// ── Arm 4: Opaque Record Persistent HAMT (rpds::HashTrieMapSync<u64, Arc<[u8]>>) ──

const HAMT_HDR_BYTES: usize = 96;

#[derive(Clone)]
struct HamtBeamNode {
    markets: HashTrieMapSync<u64, Arc<[u8]>>,
    cash_balance: i64,
    var_exposure: i64,
    total_pnl: i64,
    score: i64,
    sig: u64,
}

fn encode_opaque_market(m: &FlatMarketBook) -> Arc<[u8]> {
    let mut buf = Vec::with_capacity(HAMT_HDR_BYTES + m.book_history.len());
    buf.extend_from_slice(&m.market_id.to_le_bytes());
    buf.extend_from_slice(&m.mid_price_bps.to_le_bytes());
    buf.extend_from_slice(&m.net_inventory.to_le_bytes());
    buf.extend_from_slice(&m.realized_pnl.to_le_bytes());
    for &lvl in &m.levels {
        buf.extend_from_slice(&lvl.to_le_bytes());
    }
    buf.extend_from_slice(&m.book_history);
    Arc::from(buf)
}

fn run_opaque_hamt_once(
    sweep: &'static str,
    width: usize,
    depth: usize,
    state_kib: usize,
    budget: Option<Duration>,
    expected: Option<(i64, u64)>,
) -> (BeamSweepRow, DeadlineSnap) {
    let base = build_initial_flat(state_kib);
    let mut map = HashTrieMapSync::new_sync();
    for m in &base.markets {
        map = map.insert(m.market_id, encode_opaque_market(m));
    }

    let h0 = reset_peak_heap();
    let t0 = Instant::now();

    let mut frontier = vec![HamtBeamNode {
        markets: map,
        cash_balance: base.cash_balance,
        var_exposure: base.var_exposure,
        total_pnl: 0,
        score: 1_000_000,
        sig: 1,
    }];
    let mut transitions = 0u64;
    let mut completed_depth = 0usize;
    let mut last_in_budget = DeadlineSnap {
        depth: 0,
        transitions: 0,
        elapsed_ms: 0.0,
        retained_mib: 0.0,
        peak_mib: 0.0,
        best_score: 1_000_000,
    };

    for d in 0..depth {
        let chunk_len = frontier.len().div_ceil(WORKER_THREADS).max(1);
        let children_chunks: Vec<Vec<HamtBeamNode>> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for slice in frontier.chunks(chunk_len) {
                handles.push(s.spawn(move || {
                    let mut out = Vec::with_capacity(slice.len() * BRANCH_FACTOR);
                    for parent in slice {
                        for b in 0..BRANCH_FACTOR {
                            let act = choose_action(parent.sig, d, b);
                            let key = act.market as u64;
                            let rec = parent.markets.get(&key).expect("market exists");
                            let mid = i64::from_le_bytes(rec[8..16].try_into().unwrap());
                            let inv = i64::from_le_bytes(rec[16..24].try_into().unwrap());
                            let pnl = i64::from_le_bytes(rec[24..32].try_into().unwrap());
                            let mut levels = [0i64; NUM_LEVELS];
                            for (l, slot) in levels.iter_mut().enumerate() {
                                let off = 32 + l * 8;
                                *slot = i64::from_le_bytes(rec[off..off + 8].try_into().unwrap());
                            }
                            let history = &rec[HAMT_HDR_BYTES..];

                            let (n_mid, n_inv, n_pnl, n_lvl, n_cash) = compute_local_fill(
                                mid,
                                inv,
                                pnl,
                                history,
                                &levels,
                                parent.cash_balance,
                                act,
                                d,
                            );

                            let mut next_blob = rec.to_vec();
                            next_blob[8..16].copy_from_slice(&n_mid.to_le_bytes());
                            next_blob[16..24].copy_from_slice(&n_inv.to_le_bytes());
                            next_blob[24..32].copy_from_slice(&n_pnl.to_le_bytes());
                            let lvl_off = 32 + (act.level as usize) * 8;
                            next_blob[lvl_off..lvl_off + 8].copy_from_slice(&n_lvl.to_le_bytes());

                            let next_markets = parent.markets.insert(key, Arc::from(next_blob));
                            let next_total_pnl = parent.total_pnl + (n_pnl - pnl);

                            let mut scenarios = [0i64; VAR_SCENARIOS];
                            for m_id in 0..NUM_MARKETS as u64 {
                                let m_rec = next_markets.get(&m_id).unwrap();
                                let m_inv = i64::from_le_bytes(m_rec[16..24].try_into().unwrap());
                                accumulate_market_scenarios(
                                    m_inv,
                                    &m_rec[HAMT_HDR_BYTES..],
                                    d,
                                    &mut scenarios,
                                );
                            }
                            let (var_loss, score) =
                                finalize_var_and_score(n_cash, next_total_pnl, &scenarios);
                            let sig = next_path_sig(parent.sig, act, d);
                            out.push(HamtBeamNode {
                                markets: next_markets,
                                cash_balance: n_cash,
                                var_exposure: var_loss,
                                total_pnl: next_total_pnl,
                                score,
                                sig,
                            });
                        }
                    }
                    out
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut candidates = Vec::with_capacity(frontier.len() * BRANCH_FACTOR);
        for mut c in children_chunks {
            candidates.append(&mut c);
        }
        transitions += candidates.len() as u64;
        let keep = select_top_w_indices(&candidates, width, |n| (n.score, n.sig));
        let mut slots: Vec<Option<HamtBeamNode>> = candidates.into_iter().map(Some).collect();
        frontier = keep
            .into_iter()
            .map(|idx| slots[idx].take().unwrap())
            .collect();
        black_box(frontier[0].var_exposure);
        completed_depth = d + 1;

        let el = t0.elapsed();
        if let Some(lim) = budget {
            if el <= lim {
                last_in_budget = DeadlineSnap {
                    depth: completed_depth,
                    transitions,
                    elapsed_ms: el.as_secs_f64() * 1e3,
                    retained_mib: (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    peak_mib: (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    best_score: frontier[0].score,
                };
            } else {
                break;
            }
        }
    }

    let wall_ms = t0.elapsed().as_secs_f64() * 1e3;
    let retained_mib = (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let peak_mib = (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let best_score = frontier[0].score;
    let csum = checksum_frontier(&frontier, |n| (n.score, n.sig));
    let parity_ok = expected.is_none_or(|(eb, ec)| eb == best_score && ec == csum);
    black_box(&frontier);

    (
        BeamSweepRow {
            track: "beam_structured_state",
            sweep,
            strategy: "Opaque Record HAMT (rpds)",
            width,
            depth: completed_depth,
            state_kib,
            threads: WORKER_THREADS,
            reps: 1,
            transitions_executed: transitions,
            wall_ms,
            wall_iqr_ms: 0.0,
            wall_min_ms: wall_ms,
            wall_max_ms: wall_ms,
            us_per_frontier_step: (wall_ms * 1e3) / completed_depth.max(1) as f64,
            retained_live_mib: retained_mib,
            peak_heap_delta_mib: peak_mib,
            best_score,
            top_w_checksum: csum,
            parity_ok,
        },
        last_in_budget,
    )
}

// ── Arm 5: Hand-Written Arc-History HAMT (Bespoke Vertical Overlay) ──────────
// Models an application team writing a custom vertical COW struct for this specific schema
// (`rpds::HashTrieMapSync<u64, Arc<HandMarket>>` with `book_history: Arc<[u8]>`).

struct HandMarket {
    market_id: u64,
    mid_price_bps: i64,
    net_inventory: i64,
    realized_pnl: i64,
    book_history: Arc<[u8]>,
    levels: [i64; NUM_LEVELS],
}

#[derive(Clone)]
struct HandArcBeamNode {
    markets: HashTrieMapSync<u64, Arc<HandMarket>>,
    cash_balance: i64,
    var_exposure: i64,
    total_pnl: i64,
    score: i64,
    sig: u64,
}

fn run_hand_arc_hamt_once(
    sweep: &'static str,
    width: usize,
    depth: usize,
    state_kib: usize,
    budget: Option<Duration>,
    expected: Option<(i64, u64)>,
) -> (BeamSweepRow, DeadlineSnap) {
    let base = build_initial_flat(state_kib);
    let mut map = HashTrieMapSync::new_sync();
    for m in &base.markets {
        map = map.insert(
            m.market_id,
            Arc::new(HandMarket {
                market_id: m.market_id,
                mid_price_bps: m.mid_price_bps,
                net_inventory: m.net_inventory,
                realized_pnl: m.realized_pnl,
                book_history: Arc::from(m.book_history.clone()),
                levels: m.levels,
            }),
        );
    }

    let h0 = reset_peak_heap();
    let t0 = Instant::now();

    let mut frontier = vec![HandArcBeamNode {
        markets: map,
        cash_balance: base.cash_balance,
        var_exposure: base.var_exposure,
        total_pnl: 0,
        score: 1_000_000,
        sig: 1,
    }];
    let mut transitions = 0u64;
    let mut completed_depth = 0usize;
    let mut last_in_budget = DeadlineSnap {
        depth: 0,
        transitions: 0,
        elapsed_ms: 0.0,
        retained_mib: 0.0,
        peak_mib: 0.0,
        best_score: 1_000_000,
    };

    for d in 0..depth {
        let chunk_len = frontier.len().div_ceil(WORKER_THREADS).max(1);
        let children_chunks: Vec<Vec<HandArcBeamNode>> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for slice in frontier.chunks(chunk_len) {
                handles.push(s.spawn(move || {
                    let mut out = Vec::with_capacity(slice.len() * BRANCH_FACTOR);
                    for parent in slice {
                        for b in 0..BRANCH_FACTOR {
                            let act = choose_action(parent.sig, d, b);
                            let key = act.market as u64;
                            let cur = parent.markets.get(&key).expect("market exists");

                            let (n_mid, n_inv, n_pnl, n_lvl, n_cash) = compute_local_fill(
                                cur.mid_price_bps,
                                cur.net_inventory,
                                cur.realized_pnl,
                                &cur.book_history,
                                &cur.levels,
                                parent.cash_balance,
                                act,
                                d,
                            );

                            let mut next_levels = cur.levels;
                            next_levels[act.level as usize] = n_lvl;
                            let next_m = Arc::new(HandMarket {
                                market_id: cur.market_id,
                                mid_price_bps: n_mid,
                                net_inventory: n_inv,
                                realized_pnl: n_pnl,
                                book_history: Arc::clone(&cur.book_history),
                                levels: next_levels,
                            });

                            let next_markets = parent.markets.insert(key, next_m);
                            let next_total_pnl = parent.total_pnl + (n_pnl - cur.realized_pnl);

                            let mut scenarios = [0i64; VAR_SCENARIOS];
                            for m_id in 0..NUM_MARKETS as u64 {
                                let m = next_markets.get(&m_id).unwrap();
                                accumulate_market_scenarios(
                                    m.net_inventory,
                                    &m.book_history,
                                    d,
                                    &mut scenarios,
                                );
                            }
                            let (var_loss, score) =
                                finalize_var_and_score(n_cash, next_total_pnl, &scenarios);
                            let sig = next_path_sig(parent.sig, act, d);
                            out.push(HandArcBeamNode {
                                markets: next_markets,
                                cash_balance: n_cash,
                                var_exposure: var_loss,
                                total_pnl: next_total_pnl,
                                score,
                                sig,
                            });
                        }
                    }
                    out
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut candidates = Vec::with_capacity(frontier.len() * BRANCH_FACTOR);
        for mut c in children_chunks {
            candidates.append(&mut c);
        }
        transitions += candidates.len() as u64;
        let keep = select_top_w_indices(&candidates, width, |n| (n.score, n.sig));
        let mut slots: Vec<Option<HandArcBeamNode>> = candidates.into_iter().map(Some).collect();
        frontier = keep
            .into_iter()
            .map(|idx| slots[idx].take().unwrap())
            .collect();
        black_box(frontier[0].var_exposure);
        completed_depth = d + 1;

        let el = t0.elapsed();
        if let Some(lim) = budget {
            if el <= lim {
                last_in_budget = DeadlineSnap {
                    depth: completed_depth,
                    transitions,
                    elapsed_ms: el.as_secs_f64() * 1e3,
                    retained_mib: (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    peak_mib: (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    best_score: frontier[0].score,
                };
            } else {
                break;
            }
        }
    }

    let wall_ms = t0.elapsed().as_secs_f64() * 1e3;
    let retained_mib = (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let peak_mib = (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let best_score = frontier[0].score;
    let csum = checksum_frontier(&frontier, |n| (n.score, n.sig));
    let parity_ok = expected.is_none_or(|(eb, ec)| eb == best_score && ec == csum);
    black_box(&frontier);

    (
        BeamSweepRow {
            track: "beam_structured_state",
            sweep,
            strategy: "Hand-Written Arc-History HAMT",
            width,
            depth: completed_depth,
            state_kib,
            threads: WORKER_THREADS,
            reps: 1,
            transitions_executed: transitions,
            wall_ms,
            wall_iqr_ms: 0.0,
            wall_min_ms: wall_ms,
            wall_max_ms: wall_ms,
            us_per_frontier_step: (wall_ms * 1e3) / completed_depth.max(1) as f64,
            retained_live_mib: retained_mib,
            peak_heap_delta_mib: peak_mib,
            best_score,
            top_w_checksum: csum,
            parity_ok,
        },
        last_in_budget,
    )
}

// ── Arm 6 & 7: ProtoArc Compiled COW & Two-Tier Hybrid (Compiled COW + PARC3 k=8) ──

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledMarketBook {
    market_id: u64,
    mid_price_bps: i64,
    net_inventory: i64,
    realized_pnl: i64,
    book_history: Bytes,
    levels: [i64; NUM_LEVELS],
}

#[derive(Clone)]
struct CompiledVenueNode {
    markets: PersistentMap<u64, TypedNodeRef<CompiledMarketBook>>,
    cash_balance: i64,
    var_exposure: i64,
    total_pnl: i64,
    score: i64,
    sig: u64,
    last_checkpoint: Option<(ProtoArc, Arc<[usize; NUM_MARKETS]>)>,
}

fn make_market_protonode_with_fv(
    market_id: u64,
    mid_price_bps: i64,
    net_inventory: i64,
    realized_pnl: i64,
    history_fv: FieldValue,
    levels: &[i64; NUM_LEVELS],
) -> Arc<ProtoNode> {
    let scheme = MapScheme::Radix16V1 { threshold: 0 };
    let lvl_vec: Vec<FieldValue> = levels
        .iter()
        .map(|&q| FieldValue::Scalar(Scalar::Int64(q)))
        .collect();
    let mut m_fields = BTreeMap::new();
    m_fields.insert(1, FieldValue::Scalar(Scalar::Uint64(market_id)));
    m_fields.insert(2, FieldValue::Scalar(Scalar::Int64(mid_price_bps)));
    m_fields.insert(3, FieldValue::Scalar(Scalar::Int64(net_inventory)));
    m_fields.insert(4, FieldValue::Scalar(Scalar::Int64(realized_pnl)));
    m_fields.insert(5, history_fv);
    m_fields.insert(6, FieldValue::repeated(lvl_vec));
    Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        scheme,
        m_fields,
        Vec::new(),
    ))
}

fn make_market_protonode(
    market_id: u64,
    mid_price_bps: i64,
    net_inventory: i64,
    realized_pnl: i64,
    book_history: Bytes,
    levels: &[i64; NUM_LEVELS],
) -> Arc<ProtoNode> {
    make_market_protonode_with_fv(
        market_id,
        mid_price_bps,
        net_inventory,
        realized_pnl,
        FieldValue::Bytes(book_history),
        levels,
    )
}

fn build_cold_history_fvs(base: &FlatVenueState, sha: &Sha256Alg) -> [FieldValue; NUM_MARKETS] {
    let cfg = protoarc::provisional_chunk_config();
    std::array::from_fn(|idx| {
        let b = &base.markets[idx].book_history;
        if b.len() > cfg.inline_bytes_threshold {
            let h = protoarc_rule::hash_bytes_chunk_tree_dyn(sha, b, &cfg).unwrap();
            FieldValue::ColdBytes(protoarc::ColdRef::single(h))
        } else {
            FieldValue::Bytes(Bytes::from(b.clone()))
        }
    })
}

fn promote_incremental_to_parc3(
    node: &CompiledVenueNode,
    prev_cut: &ProtoArc,
    prev_ptrs: &[usize; NUM_MARKETS],
    cold_history_fvs: &[FieldValue; NUM_MARKETS],
) -> (ProtoArc, [usize; NUM_MARKETS]) {
    let scheme = MapScheme::Radix16V1 { threshold: 0 };
    let Some(FieldValue::MerkleMap(prev_mm_arc)) = prev_cut.root().get_field(1) else {
        unreachable!()
    };
    let mut mm = prev_mm_arc.as_ref().clone();
    let mut next_ptrs = *prev_ptrs;
    for (_, m_ref) in node.markets.iter() {
        let m_arc = match m_ref {
            TypedNodeRef::Hot(a) => a,
            TypedNodeRef::Cold(_) => unreachable!(),
        };
        let ptr = Arc::as_ptr(m_arc) as usize;
        let idx = m_arc.market_id as usize;
        if prev_ptrs[idx] != ptr {
            next_ptrs[idx] = ptr;
            let pnode = make_market_protonode_with_fv(
                m_arc.market_id,
                m_arc.mid_price_bps,
                m_arc.net_inventory,
                m_arc.realized_pnl,
                cold_history_fvs[idx].clone(),
                &m_arc.levels,
            );
            mm = mm
                .insert(
                    MapKey::Uint(m_arc.market_id),
                    FieldValue::Message(NodeRef::Hot(pnode)),
                )
                .unwrap();
        }
    }
    let mut root_fields = BTreeMap::new();
    root_fields.insert(1, FieldValue::MerkleMap(Arc::new(mm)));
    root_fields.insert(2, FieldValue::Scalar(Scalar::Int64(node.cash_balance)));
    root_fields.insert(3, FieldValue::Scalar(Scalar::Int64(node.var_exposure)));
    let cut = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        scheme,
        root_fields,
        Vec::new(),
    )));
    (cut, next_ptrs)
}

fn run_protoarc_compiled_once(
    sweep: &'static str,
    width: usize,
    depth: usize,
    state_kib: usize,
    periodic_commit_stride: Option<usize>,
    budget: Option<Duration>,
    expected: Option<(i64, u64)>,
) -> (BeamSweepRow, DeadlineSnap) {
    let base = build_initial_flat(state_kib);
    let mut pmap = PersistentMap::new();
    let mut orig_ptrs = [0usize; NUM_MARKETS];
    for m in &base.markets {
        let arc_m = Arc::new(CompiledMarketBook {
            market_id: m.market_id,
            mid_price_bps: m.mid_price_bps,
            net_inventory: m.net_inventory,
            realized_pnl: m.realized_pnl,
            book_history: Bytes::from(m.book_history.clone()),
            levels: m.levels,
        });
        orig_ptrs[m.market_id as usize] = Arc::as_ptr(&arc_m) as usize;
        pmap.insert(m.market_id, TypedNodeRef::from_arc(arc_m));
    }

    let sha = Sha256Alg::new();
    let profile = IndexingProfile::beam_explorer();
    let derived_cache: DerivedCache<i64> = profile.derived_cache();
    let cash_risk_mask = RegionMask::from_path(&FieldPath::new(vec![PathStep::field(2)])).union(
        &RegionMask::from_path(&FieldPath::new(vec![PathStep::field(3)])),
    );
    let base_parc3 = build_venue_protoarc(&base);
    let cold_history_fvs = build_cold_history_fvs(&base, &sha);
    let init_checkpoint = if periodic_commit_stride.is_some() {
        let scheme = MapScheme::Radix16V1 { threshold: 0 };
        let entries = base.markets.iter().enumerate().map(|(idx, m)| {
            let mn = make_market_protonode_with_fv(
                m.market_id,
                m.mid_price_bps,
                m.net_inventory,
                m.realized_pnl,
                cold_history_fvs[idx].clone(),
                &m.levels,
            );
            (
                MapKey::Uint(m.market_id),
                FieldValue::Message(NodeRef::Hot(mn)),
            )
        });
        let mm = MerkleMap::from_entries(entries).unwrap();
        let mut rf = BTreeMap::new();
        rf.insert(1, FieldValue::MerkleMap(Arc::new(mm)));
        rf.insert(2, FieldValue::Scalar(Scalar::Int64(base.cash_balance)));
        rf.insert(3, FieldValue::Scalar(Scalar::Int64(base.var_exposure)));
        let cold_base = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
            RedactionMode::None,
            scheme,
            rf,
            Vec::new(),
        )));
        let hot_root = base_parc3.root_hash(&sha).unwrap();
        let cold_root = cold_base.root_hash(&sha).unwrap();
        assert_eq!(
            hot_root, cold_root,
            "Hot Bytes and ColdBytes PARC3 roots must be bit-identical"
        );
        Some((cold_base, Arc::new(orig_ptrs)))
    } else {
        None
    };

    let h0 = reset_peak_heap();
    let t0 = Instant::now();

    let mut frontier = vec![CompiledVenueNode {
        markets: pmap,
        cash_balance: base.cash_balance,
        var_exposure: base.var_exposure,
        total_pnl: 0,
        score: 1_000_000,
        sig: 1,
        last_checkpoint: init_checkpoint,
    }];
    let mut transitions = 0u64;
    let mut completed_depth = 0usize;
    let mut last_in_budget = DeadlineSnap {
        depth: 0,
        transitions: 0,
        elapsed_ms: 0.0,
        retained_mib: 0.0,
        peak_mib: 0.0,
        best_score: 1_000_000,
    };

    for d in 0..depth {
        let chunk_len = frontier.len().div_ceil(WORKER_THREADS).max(1);
        let children_chunks: Vec<Vec<CompiledVenueNode>> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for slice in frontier.chunks(chunk_len) {
                handles.push(s.spawn(move || {
                    let mut out = Vec::with_capacity(slice.len() * BRANCH_FACTOR);
                    for parent in slice {
                        for b in 0..BRANCH_FACTOR {
                            let act = choose_action(parent.sig, d, b);
                            let key = act.market as u64;
                            let cur = parent
                                .markets
                                .get(&key)
                                .and_then(TypedNodeRef::as_hot)
                                .expect("hot market");

                            let (n_mid, n_inv, n_pnl, n_lvl, n_cash) = compute_local_fill(
                                cur.mid_price_bps,
                                cur.net_inventory,
                                cur.realized_pnl,
                                &cur.book_history,
                                &cur.levels,
                                parent.cash_balance,
                                act,
                                d,
                            );

                            let mut next_levels = cur.levels;
                            next_levels[act.level as usize] = n_lvl;
                            let updated_market = TypedNodeRef::hot(CompiledMarketBook {
                                market_id: cur.market_id,
                                mid_price_bps: n_mid,
                                net_inventory: n_inv,
                                realized_pnl: n_pnl,
                                book_history: cur.book_history.clone(),
                                levels: next_levels,
                            });

                            let mut next_markets = parent.markets.clone();
                            let prev_pnl = cur.realized_pnl;
                            next_markets.insert(key, updated_market);
                            let next_total_pnl = parent.total_pnl + (n_pnl - prev_pnl);

                            let mut scenarios = [0i64; VAR_SCENARIOS];
                            for (_, m_ref) in next_markets.iter() {
                                let m = m_ref.as_hot().unwrap();
                                accumulate_market_scenarios(
                                    m.net_inventory,
                                    &m.book_history,
                                    d,
                                    &mut scenarios,
                                );
                            }
                            let (var_loss, score) =
                                finalize_var_and_score(n_cash, next_total_pnl, &scenarios);
                            let sig = next_path_sig(parent.sig, act, d);
                            out.push(CompiledVenueNode {
                                markets: next_markets,
                                cash_balance: n_cash,
                                var_exposure: var_loss,
                                total_pnl: next_total_pnl,
                                score,
                                sig,
                                last_checkpoint: parent.last_checkpoint.clone(),
                            });
                        }
                    }
                    out
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut candidates = Vec::with_capacity(frontier.len() * BRANCH_FACTOR);
        for mut c in children_chunks {
            candidates.append(&mut c);
        }
        transitions += candidates.len() as u64;
        let keep = select_top_w_indices(&candidates, width, |n| (n.score, n.sig));
        let mut slots: Vec<Option<CompiledVenueNode>> = candidates.into_iter().map(Some).collect();
        frontier = keep
            .into_iter()
            .map(|idx| slots[idx].take().unwrap())
            .collect();
        black_box(frontier[0].var_exposure);
        completed_depth = d + 1;

        if let Some(stride) = periodic_commit_stride
            && (completed_depth.is_multiple_of(stride) || completed_depth == depth)
        {
            let seal_chunk = frontier.len().div_ceil(WORKER_THREADS).max(1);
            let sha_ref = &sha;
            let cache_ref = &derived_cache;
            let mask_ref = &cash_risk_mask;
            let ch_ref = &cold_history_fvs;
            std::thread::scope(|s| {
                for slice in frontier.chunks_mut(seal_chunk) {
                    s.spawn(move || {
                        for node in slice {
                            let (prev_cut, prev_ptrs) = node.last_checkpoint.as_ref().unwrap();
                            let (cut, next_ptrs) =
                                promote_incremental_to_parc3(node, prev_cut, prev_ptrs, ch_ref);
                            let root = cut.root_hash(sha_ref).unwrap();
                            let _ = cache_ref
                                .memoize_for_mask(&cut, mask_ref, || Ok::<_, ()>(node.score));
                            black_box(root);
                            node.last_checkpoint = Some((cut, Arc::new(next_ptrs)));
                        }
                    });
                }
            });
        }

        let el = t0.elapsed();
        if let Some(lim) = budget {
            if el <= lim {
                last_in_budget = DeadlineSnap {
                    depth: completed_depth,
                    transitions,
                    elapsed_ms: el.as_secs_f64() * 1e3,
                    retained_mib: (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    peak_mib: (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    best_score: frontier[0].score,
                };
            } else {
                break;
            }
        }
    }

    let wall_ms = t0.elapsed().as_secs_f64() * 1e3;
    let retained_mib = (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let peak_mib = (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let best_score = frontier[0].score;
    let csum = checksum_frontier(&frontier, |n| (n.score, n.sig));
    let parity_ok = expected.is_none_or(|(eb, ec)| eb == best_score && ec == csum);
    black_box(&frontier);

    (
        BeamSweepRow {
            track: "beam_structured_state",
            sweep,
            strategy: if periodic_commit_stride.is_some() {
                "ProtoArc Hybrid (COW + PARC3 k=8)"
            } else {
                "ProtoArc Compiled COW"
            },
            width,
            depth: completed_depth,
            state_kib,
            threads: WORKER_THREADS,
            reps: 1,
            transitions_executed: transitions,
            wall_ms,
            wall_iqr_ms: 0.0,
            wall_min_ms: wall_ms,
            wall_max_ms: wall_ms,
            us_per_frontier_step: (wall_ms * 1e3) / completed_depth.max(1) as f64,
            retained_live_mib: retained_mib,
            peak_heap_delta_mib: peak_mib,
            best_score,
            top_w_checksum: csum,
            parity_ok,
        },
        last_in_budget,
    )
}

// ── Arm 8: Dynamic ProtoArc Committed Cut (Every Barrier) ───────────────────

#[derive(Clone)]
struct ProtoArcBeamNode {
    arc: ProtoArc,
    total_pnl: i64,
    score: i64,
    sig: u64,
}

fn build_venue_protoarc(base: &FlatVenueState) -> ProtoArc {
    let scheme = MapScheme::Radix16V1 { threshold: 0 };
    let market_entries = base.markets.iter().map(|m| {
        let m_node = make_market_protonode(
            m.market_id,
            m.mid_price_bps,
            m.net_inventory,
            m.realized_pnl,
            Bytes::from(m.book_history.clone()),
            &m.levels,
        );
        (
            MapKey::Uint(m.market_id),
            FieldValue::Message(NodeRef::Hot(m_node)),
        )
    });

    let mm = MerkleMap::from_entries(market_entries).expect("build Radix16V1 markets MerkleMap");
    let mut root_fields = BTreeMap::new();
    root_fields.insert(1, FieldValue::MerkleMap(Arc::new(mm)));
    root_fields.insert(2, FieldValue::Scalar(Scalar::Int64(base.cash_balance)));
    root_fields.insert(3, FieldValue::Scalar(Scalar::Int64(base.var_exposure)));

    ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        scheme,
        root_fields,
        Vec::new(),
    )))
}

#[inline]
fn extract_market_fields(m_node: &ProtoNode) -> (i64, i64, i64, Bytes, [i64; NUM_LEVELS]) {
    let mid = match m_node.get_field(2) {
        Some(FieldValue::Scalar(Scalar::Int64(v))) => *v,
        _ => 0,
    };
    let inv = match m_node.get_field(3) {
        Some(FieldValue::Scalar(Scalar::Int64(v))) => *v,
        _ => 0,
    };
    let pnl = match m_node.get_field(4) {
        Some(FieldValue::Scalar(Scalar::Int64(v))) => *v,
        _ => 0,
    };
    let history = match m_node.get_field(5) {
        Some(FieldValue::Bytes(b)) => b.clone(),
        _ => Bytes::new(),
    };
    let mut levels = [0i64; NUM_LEVELS];
    if let Some(FieldValue::Repeated(rep)) = m_node.get_field(6) {
        for (l, slot) in levels.iter_mut().enumerate() {
            if let Some(FieldValue::Scalar(Scalar::Int64(v))) = rep.get(l) {
                *slot = *v;
            }
        }
    }
    (mid, inv, pnl, history, levels)
}

fn run_protoarc_dynamic_cut_once(
    sweep: &'static str,
    width: usize,
    depth: usize,
    state_kib: usize,
    budget: Option<Duration>,
    expected: Option<(i64, u64)>,
) -> (BeamSweepRow, DeadlineSnap) {
    let base = build_initial_flat(state_kib);
    let root_arc = build_venue_protoarc(&base);
    let sha = Sha256Alg::new();
    let profile = IndexingProfile::beam_explorer();
    let derived_cache: DerivedCache<i64> = profile.derived_cache();
    let cash_risk_mask = RegionMask::from_path(&FieldPath::new(vec![PathStep::field(2)])).union(
        &RegionMask::from_path(&FieldPath::new(vec![PathStep::field(3)])),
    );
    let _ = root_arc.root_hash(&sha).unwrap();

    let h0 = reset_peak_heap();
    let t0 = Instant::now();

    let mut frontier = vec![ProtoArcBeamNode {
        arc: root_arc,
        total_pnl: 0,
        score: 1_000_000,
        sig: 1,
    }];
    let mut transitions = 0u64;
    let mut completed_depth = 0usize;
    let mut last_in_budget = DeadlineSnap {
        depth: 0,
        transitions: 0,
        elapsed_ms: 0.0,
        retained_mib: 0.0,
        peak_mib: 0.0,
        best_score: 1_000_000,
    };

    for d in 0..depth {
        let chunk_len = frontier.len().div_ceil(WORKER_THREADS).max(1);
        let sha_ref = &sha;
        let cache_ref = &derived_cache;
        let mask_ref = &cash_risk_mask;

        let children_chunks: Vec<Vec<ProtoArcBeamNode>> = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for slice in frontier.chunks(chunk_len) {
                handles.push(s.spawn(move || {
                    let mut out = Vec::with_capacity(slice.len() * BRANCH_FACTOR);
                    for parent in slice {
                        let root = parent.arc.root();
                        let cash = match root.get_field(2) {
                            Some(FieldValue::Scalar(Scalar::Int64(v))) => *v,
                            _ => 0,
                        };
                        let Some(FieldValue::MerkleMap(mm)) = root.get_field(1) else {
                            unreachable!("Radix16V1 threshold=0 keeps MerkleMap");
                        };

                        for b in 0..BRANCH_FACTOR {
                            let act = choose_action(parent.sig, d, b);
                            let m_id = act.market as u64;
                            let Some(FieldValue::Message(NodeRef::Hot(m_node))) =
                                mm.get(&MapKey::Uint(m_id))
                            else {
                                unreachable!("market node exists");
                            };
                            let (mid, inv, pnl, history_bytes, mut levels) =
                                extract_market_fields(m_node);
                            let (n_mid, n_inv, n_pnl, n_lvl, n_cash) = compute_local_fill(
                                mid,
                                inv,
                                pnl,
                                &history_bytes,
                                &levels,
                                cash,
                                act,
                                d,
                            );
                            levels[act.level as usize] = n_lvl;

                            let updated_m_node = make_market_protonode(
                                m_id,
                                n_mid,
                                n_inv,
                                n_pnl,
                                history_bytes,
                                &levels,
                            );
                            let next_total_pnl = parent.total_pnl + (n_pnl - pnl);

                            let mut scenarios = [0i64; VAR_SCENARIOS];
                            for idx in 0..NUM_MARKETS as u64 {
                                let node_ref = if idx == m_id {
                                    &updated_m_node
                                } else {
                                    let Some(FieldValue::Message(NodeRef::Hot(sib))) =
                                        mm.get(&MapKey::Uint(idx))
                                    else {
                                        unreachable!()
                                    };
                                    sib
                                };
                                let m_inv = match node_ref.get_field(3) {
                                    Some(FieldValue::Scalar(Scalar::Int64(v))) => *v,
                                    _ => 0,
                                };
                                let m_hist = match node_ref.get_field(5) {
                                    Some(FieldValue::Bytes(b)) => b.as_ref(),
                                    _ => &[],
                                };
                                accumulate_market_scenarios(m_inv, m_hist, d, &mut scenarios);
                            }
                            let (var_loss, score) =
                                finalize_var_and_score(n_cash, next_total_pnl, &scenarios);

                            let diff = FieldDiff::new(vec![
                                FieldEdit::set(
                                    FieldPath::new(vec![PathStep::key(1, MapKey::Uint(m_id))]),
                                    FieldValue::Message(NodeRef::Hot(updated_m_node)),
                                ),
                                FieldEdit::set(
                                    FieldPath::new(vec![PathStep::field(2)]),
                                    FieldValue::Scalar(Scalar::Int64(n_cash)),
                                ),
                                FieldEdit::set(
                                    FieldPath::new(vec![PathStep::field(3)]),
                                    FieldValue::Scalar(Scalar::Int64(var_loss)),
                                ),
                            ]);
                            let child_arc = parent.arc.fork(&diff).expect("fork structured cut");
                            let sig = next_path_sig(parent.sig, act, d);
                            out.push(ProtoArcBeamNode {
                                arc: child_arc,
                                total_pnl: next_total_pnl,
                                score,
                                sig,
                            });
                        }
                    }
                    out
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut candidates = Vec::with_capacity(frontier.len() * BRANCH_FACTOR);
        for mut c in children_chunks {
            candidates.append(&mut c);
        }
        transitions += candidates.len() as u64;
        let keep = select_top_w_indices(&candidates, width, |n| (n.score, n.sig));
        let mut slots: Vec<Option<ProtoArcBeamNode>> = candidates.into_iter().map(Some).collect();
        frontier = keep
            .into_iter()
            .map(|idx| slots[idx].take().unwrap())
            .collect();

        let seal_chunk = frontier.len().div_ceil(WORKER_THREADS).max(1);
        std::thread::scope(|s| {
            for slice in frontier.chunks(seal_chunk) {
                s.spawn(move || {
                    for node in slice {
                        let root = node.arc.root_hash(sha_ref).unwrap();
                        let _ = cache_ref
                            .memoize_for_mask(&node.arc, mask_ref, || Ok::<_, ()>(node.score));
                        black_box(root);
                    }
                });
            }
        });
        completed_depth = d + 1;

        let el = t0.elapsed();
        if let Some(lim) = budget {
            if el <= lim {
                last_in_budget = DeadlineSnap {
                    depth: completed_depth,
                    transitions,
                    elapsed_ms: el.as_secs_f64() * 1e3,
                    retained_mib: (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    peak_mib: (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0),
                    best_score: frontier[0].score,
                };
            } else {
                break;
            }
        }
    }

    let wall_ms = t0.elapsed().as_secs_f64() * 1e3;
    let retained_mib = (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let peak_mib = (peak_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
    let best_score = frontier[0].score;
    let csum = checksum_frontier(&frontier, |n| (n.score, n.sig));
    let parity_ok = expected.is_none_or(|(eb, ec)| eb == best_score && ec == csum);
    black_box(&frontier);

    (
        BeamSweepRow {
            track: "beam_structured_state",
            sweep,
            strategy: "ProtoArc Dynamic Committed Cut",
            width,
            depth: completed_depth,
            state_kib,
            threads: WORKER_THREADS,
            reps: 1,
            transitions_executed: transitions,
            wall_ms,
            wall_iqr_ms: 0.0,
            wall_min_ms: wall_ms,
            wall_max_ms: wall_ms,
            us_per_frontier_step: (wall_ms * 1e3) / completed_depth.max(1) as f64,
            retained_live_mib: retained_mib,
            peak_heap_delta_mib: peak_mib,
            best_score,
            top_w_checksum: csum,
            parity_ok,
        },
        last_in_budget,
    )
}

// ── Fixed-Horizon Width vs. Terminal Quality Sweep (W = 1..4,096 at Fixed D = 24) ──
// Evaluates all widths at the EXACT SAME terminal depth D = 24 on 256 KiB venue state using
// marked-to-market Net Liquidation Value (NLV = cash + sum_m(inv_m * mid_m) - 6 * VaR - fees)
// across 6-step funding/settlement cycles (4 crossing-taker actions, 3 unhedged toxic-rebate maker
// actions, and 1 delta-hedging maker action per branch), plus iso-transition Best-of-N rollouts.

fn run_fixed_horizon_width_sweep(state_kib: usize) -> Vec<BeamWidthQualityRow> {
    let base = build_initial_flat(state_kib);
    let mut pmap = PersistentMap::new();
    for m in &base.markets {
        pmap.insert(
            m.market_id,
            TypedNodeRef::hot(CompiledMarketBook {
                market_id: m.market_id,
                mid_price_bps: m.mid_price_bps,
                net_inventory: m.net_inventory,
                realized_pnl: m.realized_pnl,
                book_history: Bytes::from(m.book_history.clone()),
                levels: m.levels,
            }),
        );
    }

    let terminal_d = 24usize;
    let widths = [1usize, 4, 16, 64, 256, 1024, 4096];
    let mut raw_results = Vec::new();

    for &w in &widths {
        let h0 = reset_peak_heap();
        let t0 = Instant::now();
        let mut frontier = vec![CompiledVenueNode {
            markets: pmap.clone(),
            cash_balance: base.cash_balance,
            var_exposure: base.var_exposure,
            total_pnl: 0,
            score: base.cash_balance,
            sig: 1,
            last_checkpoint: None,
        }];
        let mut transitions = 0u64;

        for d in 0..terminal_d {
            let chunk_len = frontier.len().div_ceil(WORKER_THREADS).max(1);
            let is_shock_step = (d + 1).is_multiple_of(6);
            let children_chunks: Vec<Vec<CompiledVenueNode>> = std::thread::scope(|s| {
                let mut handles = Vec::new();
                for slice in frontier.chunks(chunk_len) {
                    handles.push(s.spawn(move || {
                        let mut out = Vec::with_capacity(slice.len() * 8);
                        for parent in slice {
                            let mut parent_net_dir: i64 = 0;
                            for (_, m_ref) in parent.markets.iter() {
                                parent_net_dir += m_ref.as_hot().unwrap().net_inventory;
                            }

                            // Branching factor 8:
                            //   b in 0..4: wide-spread crossing taker fills (-4,200 fee)
                            //   b in 4..7: unhedged adverse-selection maker quotes (+1,800 rebate, +5 long lots)
                            //   b == 7:    delta-hedged maker quote (+650 rebate, offsets net directional exposure)
                            for b in 0..8usize {
                                let mut act = choose_action(parent.sig, d, b);
                                let fee_adj: i64 = if b < 4 {
                                    4_200
                                } else if b < 7 {
                                    act.signed_lots = 5;
                                    -1_800
                                } else {
                                    act.signed_lots = if parent_net_dir > 2 {
                                        -4
                                    } else if parent_net_dir < -2 {
                                        4
                                    } else if parent_net_dir > 0 {
                                        -2
                                    } else {
                                        2
                                    };
                                    -650
                                };

                                let key = act.market as u64;
                                let cur = parent
                                    .markets
                                    .get(&key)
                                    .and_then(TypedNodeRef::as_hot)
                                    .unwrap();
                                let (n_mid, n_inv, n_pnl, n_lvl, n_cash_raw) = compute_local_fill(
                                    cur.mid_price_bps,
                                    cur.net_inventory,
                                    cur.realized_pnl,
                                    &cur.book_history,
                                    &cur.levels,
                                    parent.cash_balance,
                                    act,
                                    d,
                                );
                                let mut n_cash = n_cash_raw - fee_adj;
                                let mut next_levels = cur.levels;
                                next_levels[act.level as usize] = n_lvl;
                                let updated_market = TypedNodeRef::hot(CompiledMarketBook {
                                    market_id: cur.market_id,
                                    mid_price_bps: n_mid,
                                    net_inventory: n_inv,
                                    realized_pnl: n_pnl,
                                    book_history: cur.book_history.clone(),
                                    levels: next_levels,
                                });
                                let mut next_markets = parent.markets.clone();
                                let prev_pnl = cur.realized_pnl;
                                next_markets.insert(key, updated_market);
                                let next_total_pnl = parent.total_pnl + (n_pnl - prev_pnl);

                                let mut scenarios = [0i64; VAR_SCENARIOS];
                                let mut net_directional: i64 = 0;
                                let mut mtm_inventory_value: i64 = 0;
                                for (_, m_ref) in next_markets.iter() {
                                    let m = m_ref.as_hot().unwrap();
                                    net_directional += m.net_inventory;
                                    mtm_inventory_value += m.net_inventory * m.mid_price_bps;
                                    accumulate_market_scenarios(
                                        m.net_inventory,
                                        &m.book_history,
                                        d,
                                        &mut scenarios,
                                    );
                                }
                                // Funding / regime liquidity settlement every 6th step: unhedged
                                // directional inventory pays quadratic margin settlement haircut.
                                if is_shock_step {
                                    n_cash -= net_directional * net_directional * 380;
                                }
                                let worst_loss =
                                    scenarios.iter().copied().min().unwrap_or(0).min(0).abs();
                                let nlv_score = n_cash + mtm_inventory_value - worst_loss * 6;
                                let sig = next_path_sig(parent.sig, act, d);
                                out.push(CompiledVenueNode {
                                    markets: next_markets,
                                    cash_balance: n_cash,
                                    var_exposure: worst_loss,
                                    total_pnl: next_total_pnl,
                                    score: nlv_score,
                                    sig,
                                    last_checkpoint: None,
                                });
                            }
                        }
                        out
                    }));
                }
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });

            let mut candidates = Vec::with_capacity(frontier.len() * 8);
            for mut c in children_chunks {
                candidates.append(&mut c);
            }
            transitions += candidates.len() as u64;
            let keep = select_top_w_indices(&candidates, w, |n| (n.score, n.sig));
            let mut slots: Vec<Option<CompiledVenueNode>> =
                candidates.into_iter().map(Some).collect();
            frontier = keep
                .into_iter()
                .map(|idx| slots[idx].take().unwrap())
                .collect();
        }
        let wall_ms = t0.elapsed().as_secs_f64() * 1e3;
        let retained_mib = (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);
        raw_results.push((
            "Retained Beam",
            w,
            transitions,
            wall_ms,
            retained_mib,
            frontier[0].score,
        ));
    }

    // Compute-matched Best-of-N independent rollouts (same transition budget as W=4,096 beam).
    let target_transitions = raw_results.last().unwrap().2;
    let n_rollouts = (target_transitions / terminal_d as u64) as usize;
    let h0 = reset_peak_heap();
    let t0 = Instant::now();
    let per_thread = n_rollouts.div_ceil(WORKER_THREADS).max(1);
    let best_bon = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for tid in 0..WORKER_THREADS {
            let start = tid * per_thread;
            let end = ((tid + 1) * per_thread).min(n_rollouts);
            let base_ref = &base;
            handles.push(s.spawn(move || {
                let mut local_best = i64::MIN;
                let base_dyn: [MarketDynamic; NUM_MARKETS] =
                    std::array::from_fn(|m| MarketDynamic {
                        mid_price_bps: base_ref.markets[m].mid_price_bps,
                        net_inventory: base_ref.markets[m].net_inventory,
                        realized_pnl: base_ref.markets[m].realized_pnl,
                        levels: base_ref.markets[m].levels,
                    });
                for r_id in start..end {
                    let mut scratch = base_dyn;
                    let mut cash = base_ref.cash_balance;
                    let mut sig = splitmix64(r_id as u64 + 1);
                    let mut score = base_ref.cash_balance;
                    for d in 0..terminal_d {
                        let mut parent_net_dir = 0i64;
                        for m in &scratch {
                            parent_net_dir += m.net_inventory;
                        }
                        let b = (splitmix64(sig ^ (d as u64)) % 8) as usize;
                        let mut act = choose_action(sig, d, b);
                        let fee_adj: i64 = if b < 4 {
                            4_200
                        } else if b < 7 {
                            act.signed_lots = 5;
                            -1_800
                        } else {
                            act.signed_lots = if parent_net_dir > 2 {
                                -4
                            } else if parent_net_dir < -2 {
                                4
                            } else if parent_net_dir > 0 {
                                -2
                            } else {
                                2
                            };
                            -650
                        };
                        let m_idx = act.market as usize;
                        let md = &mut scratch[m_idx];
                        let (n_mid, n_inv, n_pnl, n_lvl, n_cash_raw) = compute_local_fill(
                            md.mid_price_bps,
                            md.net_inventory,
                            md.realized_pnl,
                            &base_ref.markets[m_idx].book_history,
                            &md.levels,
                            cash,
                            act,
                            d,
                        );
                        md.mid_price_bps = n_mid;
                        md.net_inventory = n_inv;
                        md.realized_pnl = n_pnl;
                        md.levels[act.level as usize] = n_lvl;
                        cash = n_cash_raw - fee_adj;

                        let mut scenarios = [0i64; VAR_SCENARIOS];
                        let mut net_dir = 0i64;
                        let mut mtm_val = 0i64;
                        for m in 0..NUM_MARKETS {
                            net_dir += scratch[m].net_inventory;
                            mtm_val += scratch[m].net_inventory * scratch[m].mid_price_bps;
                            accumulate_market_scenarios(
                                scratch[m].net_inventory,
                                &base_ref.markets[m].book_history,
                                d,
                                &mut scenarios,
                            );
                        }
                        if (d + 1).is_multiple_of(6) {
                            cash -= net_dir * net_dir * 380;
                        }
                        let worst_loss = scenarios.iter().copied().min().unwrap_or(0).min(0).abs();
                        score = cash + mtm_val - worst_loss * 6;
                        sig = next_path_sig(sig, act, d);
                    }
                    local_best = local_best.max(score);
                }
                local_best
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .max()
            .unwrap_or(1_000_000)
    });
    let bon_ms = t0.elapsed().as_secs_f64() * 1e3;
    let bon_mib = (live_heap_bytes() - h0).max(0) as f64 / (1024.0 * 1024.0);

    let greedy_score = raw_results[0].5;
    let w4096_score = raw_results.last().unwrap().5;
    let span = (w4096_score - greedy_score).max(1) as f64;

    let mut out = Vec::new();
    out.push(BeamWidthQualityRow {
        track: "beam_fixed_horizon_width",
        mode: "Best-of-N Rollouts (Iso-Transitions)",
        width: n_rollouts,
        terminal_depth: terminal_d,
        transitions_executed: (n_rollouts * terminal_d) as u64,
        wall_ms: bon_ms,
        retained_live_mib: bon_mib,
        terminal_best_score: best_bon,
        pct_of_w4096_gain: 100.0 * (best_bon - greedy_score) as f64 / span,
    });
    for (mode, w, tr, ms, mib, sc) in raw_results {
        out.push(BeamWidthQualityRow {
            track: "beam_fixed_horizon_width",
            mode,
            width: w,
            terminal_depth: terminal_d,
            transitions_executed: tr,
            wall_ms: ms,
            retained_live_mib: mib,
            terminal_best_score: sc,
            pct_of_w4096_gain: 100.0 * (sc - greedy_score) as f64 / span,
        });
    }
    out
}

pub fn run() -> BeamReport {
    println!(
        "--- Track 6: 8-Arm Structured-State Live Beam Search (W = 4,096, 32 markets, 16 threads) ---"
    );
    let width = 4_096usize;
    let mut depth_rows = Vec::new();
    let mut size_rows = Vec::new();
    let mut deadline_rows = Vec::new();

    // 1. Depth Sweep at Width = 4,096, State = 64 KiB (D = 6, 12, 24, 48; 3 reps median)
    println!("\n[6A] Depth Sweep (W = {width}, State = 64 KiB, 32 markets x 2 KiB, 3 reps median)");
    println!(
        "{:<34} {:>5} {:>11} {:>9} {:>7} {:>8} {:>8} {:>11} {:>6}",
        "Strategy",
        "Depth",
        "Transitions",
        "Med(ms)",
        "IQR",
        "LiveMiB",
        "PeakMiB",
        "BestScore",
        "Parity"
    );
    for &d in &[6usize, 12, 24, 48] {
        let flat = aggregate_reps(3, || {
            run_flat_clone_once("depth_64kib", width, d, 64, None).0
        });
        let expected = Some((flat.best_score, flat.top_w_checksum));
        let replay = aggregate_reps(3, || {
            run_prefix_replay_once("depth_64kib", width, d, 64, None, expected).0
        });
        let ckpt = aggregate_reps(3, || {
            run_checkpointed_replay_once("depth_64kib", width, d, 64, None, expected).0
        });
        let hamt = aggregate_reps(3, || {
            run_opaque_hamt_once("depth_64kib", width, d, 64, None, expected).0
        });
        let hand = aggregate_reps(3, || {
            run_hand_arc_hamt_once("depth_64kib", width, d, 64, None, expected).0
        });
        let pa_comp = aggregate_reps(3, || {
            run_protoarc_compiled_once("depth_64kib", width, d, 64, None, None, expected).0
        });
        let pa_hyb = aggregate_reps(3, || {
            run_protoarc_compiled_once(
                "depth_64kib",
                width,
                d,
                64,
                Some(CHECKPOINT_STRIDE),
                None,
                expected,
            )
            .0
        });
        let pa_cut = aggregate_reps(3, || {
            run_protoarc_dynamic_cut_once("depth_64kib", width, d, 64, None, expected).0
        });

        for r in [
            &flat, &replay, &ckpt, &hamt, &hand, &pa_comp, &pa_hyb, &pa_cut,
        ] {
            assert!(
                r.parity_ok,
                "score/frontier parity mismatch on {} at D={d}",
                r.strategy
            );
            println!(
                "{:<34} {:>5} {:>11} {:>9.2} {:>7.2} {:>8.2} {:>8.2} {:>11} {:>6}",
                r.strategy,
                r.depth,
                r.transitions_executed,
                r.wall_ms,
                r.wall_iqr_ms,
                r.retained_live_mib,
                r.peak_heap_delta_mib,
                r.best_score,
                "OK"
            );
        }
        depth_rows.extend([flat, replay, ckpt, hamt, hand, pa_comp, pa_hyb, pa_cut]);
    }

    // 2. World-State Size Crossover at Width = 4,096, Depth = 24 (2..256 KiB, N = 5 reps median + IQR)
    println!(
        "\n[6B] World-State Size Crossover (W = {width}, D = 24, State = 2..256 KiB, {SIZE_SWEEP_REPS} reps median + IQR)"
    );
    println!(
        "{:<34} {:>6} {:>11} {:>9} {:>7} {:>8} {:>8} {:>11} {:>6}",
        "Strategy",
        "SizeK",
        "Transitions",
        "Med(ms)",
        "IQR",
        "LiveMiB",
        "PeakMiB",
        "BestScore",
        "Parity"
    );
    for &kib in &[2usize, 16, 64, 256] {
        let flat = aggregate_reps(SIZE_SWEEP_REPS, || {
            run_flat_clone_once("size_d24", width, 24, kib, None).0
        });
        let expected = Some((flat.best_score, flat.top_w_checksum));
        let replay = aggregate_reps(SIZE_SWEEP_REPS, || {
            run_prefix_replay_once("size_d24", width, 24, kib, None, expected).0
        });
        let ckpt = aggregate_reps(SIZE_SWEEP_REPS, || {
            run_checkpointed_replay_once("size_d24", width, 24, kib, None, expected).0
        });
        let hamt = aggregate_reps(SIZE_SWEEP_REPS, || {
            run_opaque_hamt_once("size_d24", width, 24, kib, None, expected).0
        });
        let hand = aggregate_reps(SIZE_SWEEP_REPS, || {
            run_hand_arc_hamt_once("size_d24", width, 24, kib, None, expected).0
        });
        let pa_comp = aggregate_reps(SIZE_SWEEP_REPS, || {
            run_protoarc_compiled_once("size_d24", width, 24, kib, None, None, expected).0
        });
        let pa_hyb = aggregate_reps(SIZE_SWEEP_REPS, || {
            run_protoarc_compiled_once(
                "size_d24",
                width,
                24,
                kib,
                Some(CHECKPOINT_STRIDE),
                None,
                expected,
            )
            .0
        });
        let pa_cut = aggregate_reps(SIZE_SWEEP_REPS, || {
            run_protoarc_dynamic_cut_once("size_d24", width, 24, kib, None, expected).0
        });

        for r in [
            &flat, &replay, &ckpt, &hamt, &hand, &pa_comp, &pa_hyb, &pa_cut,
        ] {
            assert!(
                r.parity_ok,
                "score/frontier parity mismatch on {} at {kib} KiB",
                r.strategy
            );
            println!(
                "{:<34} {:>6} {:>11} {:>9.2} {:>7.2} {:>8.2} {:>8.2} {:>11} {:>6}",
                r.strategy,
                r.state_kib,
                r.transitions_executed,
                r.wall_ms,
                r.wall_iqr_ms,
                r.retained_live_mib,
                r.peak_heap_delta_mib,
                r.best_score,
                "OK"
            );
        }
        size_rows.extend([flat, replay, ckpt, hamt, hand, pa_comp, pa_hyb, pa_cut]);
    }

    // 3. Strict Pre-Deadline Horizon Reached (<= 300.0 ms completed, 256 MiB memory cap, 256 KiB state)
    let budget_ms = 300u64;
    let mem_cap_mib = 256.0f64;
    let max_depth = 64usize;
    let budget = Some(Duration::from_millis(budget_ms));
    println!(
        "\n[6C] Strict Pre-Deadline Horizon Reached (Last generation completed <= {budget_ms}.0 ms, MemCap = {mem_cap_mib:.0} MiB, State = 256 KiB)"
    );
    println!(
        "{:<34} {:>8} {:>11} {:>9} {:>8} {:>8} {:>7}",
        "Strategy", "Depth<=T", "Transitions", "Done(ms)", "LiveMiB", "PeakMiB", "MemCap"
    );
    let dl_runs = [
        (
            "Flat Clone Retained",
            run_flat_clone_once("deadline_256kib", width, max_depth, 256, budget).1,
        ),
        (
            "Stateless Prefix Replay",
            run_prefix_replay_once("deadline_256kib", width, max_depth, 256, budget, None).1,
        ),
        (
            "Checkpointed Replay (k=8)",
            run_checkpointed_replay_once("deadline_256kib", width, max_depth, 256, budget, None).1,
        ),
        (
            "Opaque Record HAMT (rpds)",
            run_opaque_hamt_once("deadline_256kib", width, max_depth, 256, budget, None).1,
        ),
        (
            "Hand-Written Arc-History HAMT",
            run_hand_arc_hamt_once("deadline_256kib", width, max_depth, 256, budget, None).1,
        ),
        (
            "ProtoArc Compiled COW",
            run_protoarc_compiled_once(
                "deadline_256kib",
                width,
                max_depth,
                256,
                None,
                budget,
                None,
            )
            .1,
        ),
        (
            "ProtoArc Hybrid (COW + PARC3 k=8)",
            run_protoarc_compiled_once(
                "deadline_256kib",
                width,
                max_depth,
                256,
                Some(CHECKPOINT_STRIDE),
                budget,
                None,
            )
            .1,
        ),
        (
            "ProtoArc Dynamic Committed Cut",
            run_protoarc_dynamic_cut_once("deadline_256kib", width, max_depth, 256, budget, None).1,
        ),
    ];
    for (strat, snap) in dl_runs {
        let within_cap = snap.peak_mib <= mem_cap_mib;
        println!(
            "{:<34} {:>8} {:>11} {:>9.2} {:>8.2} {:>8.2} {:>7}",
            strat,
            snap.depth,
            snap.transitions,
            snap.elapsed_ms,
            snap.retained_mib,
            snap.peak_mib,
            if within_cap { "PASS" } else { "EXCEED" }
        );
        deadline_rows.push(BeamDeadlineRow {
            track: "beam_deadline",
            strategy: strat,
            width,
            max_depth,
            state_kib: 256,
            budget_ms,
            mem_cap_mib,
            within_mem_cap: within_cap,
            depth_reached: snap.depth,
            transitions_completed: snap.transitions,
            completed_elapsed_ms: snap.elapsed_ms,
            retained_live_mib: snap.retained_mib,
            peak_heap_delta_mib: snap.peak_mib,
            cumulative_score_at_depth: snap.best_score,
        });
    }

    // 4. Fixed-Horizon Width vs. Terminal Quality Sweep (Fixed D = 24, W = 1..4,096 + Best-of-N)
    println!(
        "\n[6D] Fixed-Horizon Width vs. Terminal Quality (Fixed D = 24, 256 KiB State, Periodic Regime Liquidity Shocks)"
    );
    println!(
        "{:<36} {:>7} {:>11} {:>9} {:>8} {:>12} {:>9}",
        "Mode", "Width", "Transitions", "Wall(ms)", "LiveMiB", "TermScore@24", "%MaxGain"
    );
    let width_quality_rows = run_fixed_horizon_width_sweep(256);
    for r in &width_quality_rows {
        println!(
            "{:<36} {:>7} {:>11} {:>9.2} {:>8.2} {:>12} {:>8.1}%",
            r.mode,
            r.width,
            r.transitions_executed,
            r.wall_ms,
            r.retained_live_mib,
            r.terminal_best_score,
            r.pct_of_w4096_gain
        );
    }
    println!();

    BeamReport {
        depth_rows,
        size_rows,
        deadline_rows,
        width_quality_rows,
    }
}
