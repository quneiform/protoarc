// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Single-source-of-truth loader and cohort validator for `bench/paper_cohorts.toml`.
//!
//! Ensures every benchmark runner, chart, and paper table shares identical representation
//! display names, cohort parameters, and unified metric strata so cross-table naming drift
//! cannot recur.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use protoarc::{HasherAlg, IndexingProfile, Sha256Alg};
use serde::{Deserialize, Serialize};

use crate::config::{
    AlgebraConfig, BranchingConfig, CrossoverConfig, DistanceConfig, LoadedConfig, MetaConfig,
    SuiteConfig,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PaperCohortsManifest {
    pub meta: PaperMeta,
    pub taxonomy: Taxonomy,
    pub cohorts: Cohorts,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PaperMeta {
    pub schema_version: u32,
    pub protoarc_version: String,
    #[serde(default)]
    pub default_commitment_profile: Option<String>,
    pub paper_scope: Vec<String>,
    pub seed: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Taxonomy {
    #[serde(default)]
    pub indexing_profiles: BTreeMap<String, IndexingProfileSpec>,
    pub representations: BTreeMap<String, RepresentationSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IndexingProfileSpec {
    pub verify_mode: String,
    pub sync_mode: String,
    pub track_cuts: bool,
    pub ordered_bucket_cache_capacity: usize,
    pub description: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RepresentationSpec {
    pub display_name: String,
    pub category: String,
    pub hashed: bool,
    pub structural_sharing: bool,
    #[serde(default)]
    pub commitment_profile: Option<String>,
    #[serde(default)]
    pub indexing_profile: Option<String>,
    pub description: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Cohorts {
    pub rq1_crossover: Rq1CrossoverCohort,
    pub rq1_incremental_wire: Rq1IncrementalWireCohort,
    pub rq2_storage_ablation: Rq2StorageAblationCohort,
    pub rq2_branching: Rq2BranchingCohort,
    pub rq2_large_state_mt: Rq2LargeStateMtCohort,
    #[serde(default)]
    pub rq2_memo_entropy: Option<PaperBenchJsonCohort>,
    pub rq3_algebra: Rq3AlgebraCohort,
    pub rq3_cohort_sdc: Rq3CohortSdcCohort,
    #[serde(default, alias = "rq3_encrypted_tee")]
    pub rq3_encrypted_slab: Option<PaperBenchJsonCohort>,
    #[serde(default)]
    pub rq3_celestia_da_view: Option<PaperBenchJsonCohort>,
    #[serde(default)]
    pub rq3_prio_snip: Option<PaperBenchJsonCohort>,
    #[serde(default)]
    pub rq3_creativetrace_hypotheses: Option<PaperBenchJsonCohort>,
    pub rq4_blockchain_systems: Rq4BlockchainSystemsCohort,
    pub rq5_zkvm: Rq5ZkvmCohort,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PaperBenchJsonCohort {
    pub rq: String,
    pub title: String,
    pub runner: String,
    pub cases_file: String,
    pub reps: usize,
    pub representations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq1CrossoverCohort {
    pub rq: String,
    pub title: String,
    pub runner: String,
    pub track: String,
    pub base_records: usize,
    pub edits_per_size: usize,
    pub payload_sizes: Vec<usize>,
    pub decomp_records: usize,
    pub decomp_edits: usize,
    pub depth_sweep: Vec<usize>,
    pub size_sweep: Vec<usize>,
    pub representations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq1IncrementalWireCohort {
    pub rq: String,
    pub title: String,
    pub runner: String,
    pub case_ids: Vec<String>,
    pub reps: usize,
    pub representations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq2StorageAblationCohort {
    pub rq: String,
    pub title: String,
    pub runner: String,
    pub track: String,
    pub grid_side: usize,
    pub point_reads: usize,
    pub range_iters: usize,
    pub range_span: u64,
    pub morton_box_side: u64,
    pub sync_write_iters: usize,
    pub batch_size: usize,
    pub batch_count: usize,
    pub payload_bytes: usize,
    pub backends: Vec<String>,
    pub representations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq2BranchingCohort {
    pub rq: String,
    pub title: String,
    pub runner: String,
    pub track: String,
    pub branches: usize,
    pub base_records: usize,
    pub memo_bytes: usize,
    pub hist_reads: usize,
    pub workloads_st: Vec<String>,
    pub workloads_mt: Vec<String>,
    pub threads_mt: Vec<usize>,
    pub parent_modes_mt: Vec<String>,
    pub representations_st: Vec<String>,
    pub representations_mt: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq2LargeStateMtCohort {
    pub rq: String,
    pub title: String,
    pub runner: String,
    pub case_ids: Vec<String>,
    pub reps: usize,
    pub k: usize,
    pub value_pad_bytes: usize,
    pub edits_per_block: usize,
    pub threads: Vec<usize>,
    pub representations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq3AlgebraCohort {
    pub rq: String,
    pub title: String,
    pub runner: String,
    pub track: String,
    pub representations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq3CohortSdcCohort {
    pub rq: String,
    pub title: String,
    pub runner: String,
    pub case_ids: Vec<String>,
    pub reps: usize,
    pub cohort_size: usize,
    pub strata: usize,
    pub representations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq4BlockchainSystemsCohort {
    pub rq: String,
    pub title: String,
    pub call_iterations: usize,
    pub matched_fork_wall_k: usize,
    pub reorg_depth: usize,
    pub ram_budget_mib: usize,
    pub required_metrics: Vec<String>,
    pub abci: Rq4AbciSubCohort,
    pub evm: Rq4EvmSubCohort,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq4AbciSubCohort {
    pub rq: String,
    pub runner: String,
    pub tier: String,
    pub max_branches: usize,
    pub mempool_overlap_bps: usize,
    pub representations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq4EvmSubCohort {
    pub rq: String,
    pub runner: String,
    pub account_tiers: Vec<usize>,
    pub representations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq5ZkvmCohort {
    pub rq: String,
    pub title: String,
    pub provers: Vec<String>,
    pub reps: usize,
    pub require_cold_slab_hydration: bool,
    pub require_tamper_canaries: bool,
    pub single_key: Rq5SingleKeySubCohort,
    pub cohort_eligibility: Rq5CohortEligibilitySubCohort,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq5SingleKeySubCohort {
    pub rq: String,
    pub title: String,
    pub k_sweep: Vec<usize>,
    pub representations: Vec<String>,
    pub witness_modes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Rq5CohortEligibilitySubCohort {
    pub rq: String,
    pub title: String,
    pub k: usize,
    pub representations: Vec<String>,
    pub witness_modes: Vec<String>,
}

impl PaperCohortsManifest {
    pub fn default_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("paper_cohorts.toml")
    }

    pub fn load_from_path(path: &Path) -> (Self, String) {
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let manifest: Self = toml::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        manifest.validate(&raw);
        let digest = Sha256Alg::new().hash_parts(&[raw.as_bytes()]);
        let sha256_hex = digest
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        (manifest, sha256_hex)
    }

    pub fn validate(&self, raw_toml: &str) {
        let reps = &self.taxonomy.representations;
        assert!(
            !reps.is_empty(),
            "taxonomy.representations must not be empty"
        );

        let canonical_indexing_profiles = [
            IndexingProfile::stateless_verifier().name(),
            IndexingProfile::beam_explorer().name(),
            IndexingProfile::reactive_indexed().name(),
            IndexingProfile::protected_slab().name(),
        ];
        for id in self.taxonomy.indexing_profiles.keys() {
            assert!(
                canonical_indexing_profiles.contains(&id.as_str()),
                "taxonomy.indexing_profiles `{id}` must match a canonical IndexingProfile preset"
            );
        }

        // Enforce unique canonical display names and valid explicit profiles across the paper taxonomy.
        let mut seen_names = BTreeSet::new();
        for (id, spec) in reps {
            assert!(
                !spec.display_name.trim().is_empty(),
                "representation `{id}` has empty display_name"
            );
            assert!(
                seen_names.insert(spec.display_name.as_str()),
                "duplicate display_name `{}` on representation `{id}`",
                spec.display_name
            );
            if spec.category == "protoarc" {
                let Some(ref prof) = spec.indexing_profile else {
                    panic!(
                        "protoarc representation `{id}` must declare an explicit indexing_profile"
                    );
                };
                assert!(
                    canonical_indexing_profiles.contains(&prof.as_str()),
                    "representation `{id}` references unknown indexing_profile `{prof}`"
                );
                if !self.taxonomy.indexing_profiles.is_empty() {
                    assert!(
                        self.taxonomy.indexing_profiles.contains_key(prof),
                        "representation `{id}` indexing_profile `{prof}` missing from taxonomy.indexing_profiles"
                    );
                }
            }
        }

        let check_refs = |cohort: &str, ids: &[String]| {
            for id in ids {
                assert!(
                    reps.contains_key(id),
                    "cohort `{cohort}` references unknown representation `{id}`"
                );
            }
        };

        check_refs("rq1_crossover", &self.cohorts.rq1_crossover.representations);
        check_refs(
            "rq1_incremental_wire",
            &self.cohorts.rq1_incremental_wire.representations,
        );
        check_refs(
            "rq2_storage_ablation",
            &self.cohorts.rq2_storage_ablation.representations,
        );
        check_refs(
            "rq2_branching.st",
            &self.cohorts.rq2_branching.representations_st,
        );
        check_refs(
            "rq2_branching.mt",
            &self.cohorts.rq2_branching.representations_mt,
        );
        check_refs(
            "rq2_large_state_mt",
            &self.cohorts.rq2_large_state_mt.representations,
        );
        check_refs("rq3_algebra", &self.cohorts.rq3_algebra.representations);
        check_refs(
            "rq3_cohort_sdc",
            &self.cohorts.rq3_cohort_sdc.representations,
        );
        for (label, opt) in [
            ("rq2_memo_entropy", &self.cohorts.rq2_memo_entropy),
            ("rq3_encrypted_slab", &self.cohorts.rq3_encrypted_slab),
            ("rq3_celestia_da_view", &self.cohorts.rq3_celestia_da_view),
            ("rq3_prio_snip", &self.cohorts.rq3_prio_snip),
            (
                "rq3_creativetrace_hypotheses",
                &self.cohorts.rq3_creativetrace_hypotheses,
            ),
        ] {
            if let Some(c) = opt {
                check_refs(label, &c.representations);
            }
        }
        check_refs(
            "rq4.abci",
            &self.cohorts.rq4_blockchain_systems.abci.representations,
        );
        check_refs(
            "rq4.evm",
            &self.cohorts.rq4_blockchain_systems.evm.representations,
        );
        check_refs(
            "rq5.single_key",
            &self.cohorts.rq5_zkvm.single_key.representations,
        );
        check_refs(
            "rq5.cohort_eligibility",
            &self.cohorts.rq5_zkvm.cohort_eligibility.representations,
        );

        // Enforce that every MT branching representation is also present in ST branching,
        // and that Bare HAMT (rpds) is included in both RQ2.2/2.3 and RQ2.4.
        for id in &self.cohorts.rq2_branching.representations_mt {
            assert!(
                self.cohorts.rq2_branching.representations_st.contains(id),
                "rq2_branching MT representation `{id}` missing from ST representations"
            );
        }
        assert!(
            self.cohorts
                .rq2_branching
                .representations_mt
                .iter()
                .any(|r| r == "bare_hamt_rpds"),
            "rq2_branching MT must include bare_hamt_rpds"
        );
        assert!(
            self.cohorts
                .rq2_large_state_mt
                .representations
                .iter()
                .any(|r| r == "bare_hamt_rpds"),
            "rq2_large_state_mt must include bare_hamt_rpds"
        );

        // Enforce that RQ4 ABCI and EVM both include protoarc_sealed_slab and protoarc_eager_hash.
        for req in ["protoarc_sealed_slab", "protoarc_eager_hash"] {
            assert!(
                self.cohorts
                    .rq4_blockchain_systems
                    .abci
                    .representations
                    .iter()
                    .any(|r| r == req),
                "rq4.abci missing required ProtoArc mode `{req}`"
            );
            assert!(
                self.cohorts
                    .rq4_blockchain_systems
                    .evm
                    .representations
                    .iter()
                    .any(|r| r == req),
                "rq4.evm missing required ProtoArc mode `{req}`"
            );
        }

        // Enforce that RQ5.2 includes both verifiable-negative derived-index modes and tamper canaries.
        assert!(
            self.cohorts.rq5_zkvm.require_cold_slab_hydration,
            "rq5_zkvm must require cold-slab demand hydration"
        );
        assert!(
            self.cohorts.rq5_zkvm.require_tamper_canaries,
            "rq5_zkvm must require tamper canaries"
        );
        for req_mode in [
            "ProtoArc · Indexed Negative (Query)",
            "ProtoArc · Derived Index Update (Per-Write)",
        ] {
            assert!(
                self.cohorts
                    .rq5_zkvm
                    .cohort_eligibility
                    .witness_modes
                    .iter()
                    .any(|m| m == req_mode),
                "rq5.cohort_eligibility missing required verifiable-negative mode `{req_mode}`"
            );
        }

        // Enforce zero retired words in the canonical paper manifest.
        let lower = raw_toml.to_ascii_lowercase();
        for banned in [" claim", " claims", " contribution", " contributions"] {
            assert!(
                !lower.contains(banned),
                "paper_cohorts.toml contains retired term `{}`",
                banned.trim()
            );
        }
    }

    /// Resolve a `protoarc-05-suite` `LoadedConfig` + track name directly from a named paper cohort.
    pub fn to_suite_config(
        &self,
        path: &Path,
        sha256_hex: String,
        cohort_id: &str,
    ) -> (LoadedConfig, &'static str) {
        let track = match cohort_id {
            "rq1_crossover" => "crossover",
            "rq2_storage_ablation" => "distance",
            "rq2_branching" => "branching",
            "rq3_algebra" => "algebra",
            "all" => "all",
            other => panic!(
                "unknown protoarc-05-suite paper cohort `{other}` (expected rq1_crossover|rq2_storage_ablation|rq2_branching|rq3_algebra|all)"
            ),
        };
        let d = &self.cohorts.rq2_storage_ablation;
        let b = &self.cohorts.rq2_branching;
        let x = &self.cohorts.rq1_crossover;
        let cfg = SuiteConfig {
            meta: MetaConfig {
                profile: format!("paper-cohort:{cohort_id}"),
                schema_version: self.meta.schema_version,
                seed: self.meta.seed,
            },
            distance: DistanceConfig {
                grid_side: d.grid_side,
                point_reads: d.point_reads,
                range_iters: d.range_iters,
                range_span: d.range_span,
                morton_box_side: d.morton_box_side,
                sync_write_iters: d.sync_write_iters,
                batch_size: d.batch_size,
                batch_count: d.batch_count,
                payload_bytes: d.payload_bytes,
            },
            branching: BranchingConfig {
                branches: b.branches,
                base_records: b.base_records,
                memo_bytes: b.memo_bytes,
                hist_reads: b.hist_reads,
            },
            crossover: CrossoverConfig {
                base_records: x.base_records,
                edits_per_size: x.edits_per_size,
                decomp_records: x.decomp_records,
                decomp_edits: x.decomp_edits,
                read_iters: 2000,
            },
            algebra: AlgebraConfig::default(),
        };
        (
            LoadedConfig {
                path: path.display().to_string(),
                sha256_hex,
                config: cfg,
            },
            track,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paper_cohorts_toml_is_valid_and_consistent_across_rq1_to_rq5() {
        let path = PaperCohortsManifest::default_path();
        let (manifest, sha) = PaperCohortsManifest::load_from_path(&path);
        assert_eq!(sha.len(), 64);
        assert_eq!(manifest.meta.protoarc_version, "0.9.2");
        assert_eq!(manifest.cohorts.rq1_crossover.payload_sizes.len(), 10);
        assert_eq!(
            manifest
                .cohorts
                .rq4_blockchain_systems
                .required_metrics
                .len(),
            9
        );
        let (loaded, track) = manifest.to_suite_config(&path, sha, "rq2_branching");
        assert_eq!(track, "branching");
        assert_eq!(loaded.config.branching.branches, 4096);
    }
}
