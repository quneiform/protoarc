// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.5 Continuous Single-Variable Benchmark & Correctness Harness.
//!
//! Run:
//!   cargo run --release -- --config configs/canon_small.toml
//!   cargo run --release -- --config configs/canon_medium.toml --json /tmp/protoarc-05-bench.jsonl
//!   cargo run --release -- --scale small|medium --track distance|branching|crossover|compat|all

mod clever_bare;
mod config;
mod paper_cohorts;
mod track_algebra;
mod track_beam;
mod track_branching;
mod track_compat;
mod track_crossover;
mod track_distance;
mod track_vmm;

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use config::SuiteConfig;

// Exact live heap tracking across the process (used for Track 2 branching memory measurements).
pub struct CountingAllocator;

static LIVE_BYTES: AtomicI64 = AtomicI64::new(0);
static PEAK_BYTES: AtomicI64 = AtomicI64::new(0);

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;

// SAFETY: delegates every allocation directly to `std::alloc::System`.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let cur = LIVE_BYTES.fetch_add(layout.size() as i64, Ordering::Relaxed)
                + layout.size() as i64;
            PEAK_BYTES.fetch_max(cur, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size() as i64, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            let delta = new_size as i64 - layout.size() as i64;
            let cur = LIVE_BYTES.fetch_add(delta, Ordering::Relaxed) + delta;
            PEAK_BYTES.fetch_max(cur, Ordering::Relaxed);
        }
        new_ptr
    }
}

pub fn live_heap_bytes() -> i64 {
    LIVE_BYTES.load(Ordering::Relaxed)
}

pub fn reset_peak_heap() -> i64 {
    let cur = live_heap_bytes();
    PEAK_BYTES.store(cur, Ordering::Relaxed);
    cur
}

pub fn peak_heap_bytes() -> i64 {
    PEAK_BYTES.load(Ordering::Relaxed)
}

pub fn percentile(sorted: &[Duration], pct: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn dir_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                total += dir_bytes(&p);
            } else if let Ok(meta) = p.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut config_path: Option<PathBuf> = None;
    let mut paper_cohort: Option<String> = None;
    let mut scale_name = "small".to_string();
    let mut track = "all".to_string();
    let mut json_path: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                config_path = Some(PathBuf::from(
                    args.get(i).expect("--config requires a path"),
                ));
            }
            "--paper-cohort" => {
                i += 1;
                paper_cohort = Some(
                    args.get(i)
                        .expect("--paper-cohort requires a cohort id")
                        .clone(),
                );
            }
            "--scale" => {
                i += 1;
                scale_name = args.get(i).expect("--scale requires small|medium").clone();
            }
            "--track" => {
                i += 1;
                track = args.get(i).cloned().unwrap_or_else(|| "all".to_string());
            }
            "--json" => {
                i += 1;
                json_path = args.get(i).map(PathBuf::from);
            }
            other => panic!("unknown arg: {other}"),
        }
        i += 1;
    }

    let loaded = if let Some(cohort_id) = paper_cohort.as_deref() {
        let manifest_path =
            config_path.unwrap_or_else(paper_cohorts::PaperCohortsManifest::default_path);
        let (manifest, sha) = paper_cohorts::PaperCohortsManifest::load_from_path(&manifest_path);
        let (cfg_loaded, cohort_track) = manifest.to_suite_config(&manifest_path, sha, cohort_id);
        if track == "all" {
            track = cohort_track.to_string();
        }
        cfg_loaded
    } else {
        let resolved_path = config_path.unwrap_or_else(|| SuiteConfig::canon_path(&scale_name));
        SuiteConfig::load_from_path(&resolved_path)
    };
    let cfg = &loaded.config;

    let mut jsonl_lines: Vec<String> = Vec::new();
    jsonl_lines.push(serde_json::to_string(&loaded).unwrap());

    let work_dir = std::env::temp_dir().join(format!("protoarc-05-suite-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).expect("mkdir");

    println!(
        "=== ProtoArc 0.5 Unified Benchmark & Correctness Suite (profile={}, config={}, sha256={}..., track={track}) ===\n",
        cfg.meta.profile,
        loaded.path,
        &loaded.sha256_hex[..12],
    );

    if track == "all" || track == "compat" {
        let report = track_compat::run(&work_dir.join("compat"));
        jsonl_lines.push(serde_json::to_string(&report).unwrap());
    }

    if track == "all" || track == "distance" {
        let rows = track_distance::run(&work_dir.join("distance"), &cfg.distance);
        for r in &rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
    }

    if track == "all" || track == "branching" {
        let report = track_branching::run(&cfg.branching);
        for r in &report.rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.mt_rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
    }

    if track == "all" || track == "crossover" {
        let report = track_crossover::run(&cfg.crossover);
        for r in &report.crossover_rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        jsonl_lines.push(serde_json::to_string(&report.decomposition).unwrap());
        for r in &report.depth_rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.size_rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
    }

    if track == "all" || track == "algebra" {
        let report = track_algebra::run(&work_dir.join("algebra"), &cfg.algebra);
        for r in &report.fast_path {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.overlap {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.committed_mask {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.engine {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.partial_hydration {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.exposure {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.region_memo {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
    }

    if track == "all" || track == "beam" {
        let report = track_beam::run();
        for r in &report.depth_rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.size_rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.deadline_rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
        for r in &report.width_quality_rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
    }

    if track == "all" || track == "vmm" {
        let report = track_vmm::run(&work_dir.join("vmm"));
        for r in &report.rows {
            jsonl_lines.push(serde_json::to_string(r).unwrap());
        }
    }

    let _ = fs::remove_dir_all(&work_dir);

    if let Some(p) = json_path {
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut f = File::create(&p).expect("create jsonl");
        for line in &jsonl_lines {
            writeln!(f, "{line}").expect("write jsonl");
        }
        println!(
            "\nWrote {} JSONL records to {}",
            jsonl_lines.len(),
            p.display()
        );
    }
}
