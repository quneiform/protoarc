// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical TOML configuration for `protoarc-05-suite`.
//!
//! Every benchmark run loads an explicit TOML profile (defaulting to
//! `configs/canon_small.toml` or `configs/canon_medium.toml`) and stamps the resolved
//! parameters + SHA-256 config digest into stdout and JSONL output so parameter drift is
//! impossible.

use std::fs;
use std::path::{Path, PathBuf};

use protoarc::{HasherAlg, Sha256Alg};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SuiteConfig {
    pub meta: MetaConfig,
    pub distance: DistanceConfig,
    pub branching: BranchingConfig,
    #[serde(default)]
    pub crossover: CrossoverConfig,
    #[serde(default)]
    pub algebra: AlgebraConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AlgebraConfig {
    pub fast_path_iters: usize,
    pub overlap_edit_counts: Vec<usize>,
}

impl Default for AlgebraConfig {
    fn default() -> Self {
        Self {
            fast_path_iters: 50_000,
            overlap_edit_counts: vec![8, 32, 128, 512, 2048],
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CrossoverConfig {
    pub base_records: usize,
    pub edits_per_size: usize,
    pub decomp_records: usize,
    pub decomp_edits: usize,
    pub read_iters: usize,
}

impl Default for CrossoverConfig {
    fn default() -> Self {
        Self {
            base_records: 1024,
            edits_per_size: 64,
            decomp_records: 2048,
            decomp_edits: 256,
            read_iters: 2000,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MetaConfig {
    pub profile: String,
    pub schema_version: u32,
    pub seed: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DistanceConfig {
    pub grid_side: usize,
    pub point_reads: usize,
    pub range_iters: usize,
    pub range_span: u64,
    pub morton_box_side: u64,
    pub sync_write_iters: usize,
    pub batch_size: usize,
    pub batch_count: usize,
    pub payload_bytes: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BranchingConfig {
    pub branches: usize,
    pub base_records: usize,
    pub memo_bytes: usize,
    pub hist_reads: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct LoadedConfig {
    pub path: String,
    pub sha256_hex: String,
    pub config: SuiteConfig,
}

impl SuiteConfig {
    pub fn load_from_path(path: &Path) -> LoadedConfig {
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read TOML config {}: {e}", path.display()));
        let config: SuiteConfig = toml::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse TOML config {}: {e}", path.display()));
        config.validate();
        let digest = Sha256Alg::new().hash_parts(&[raw.as_bytes()]);
        let sha256_hex = digest
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        LoadedConfig {
            path: path.display().to_string(),
            sha256_hex,
            config,
        }
    }

    pub fn canon_path(scale_name: &str) -> PathBuf {
        let file = match scale_name {
            "small" => "canon_small.toml",
            "medium" => "canon_medium.toml",
            other => panic!("unknown --scale {other:?} (use small|medium or --config <file.toml>)"),
        };
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        manifest_dir.join("configs").join(file)
    }

    fn validate(&self) {
        assert!(
            self.distance.grid_side >= 36,
            "distance.grid_side must be >= 36"
        );
    }
}
