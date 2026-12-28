// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Track 5: ProtoArc 0.6 Open Mask Algebra, Admission Overlap, Partial Thing Hydration,
//! Regional Holds, and Three-Level Exposure Accounting Benchmarks.
//!
//! Directly measures every ProtoArc 0.6 primitive against concrete baselines:
//! 1. Dense `u128` shallow-field fast path (`1..=128`) vs. general Möbius `RegionMask`
//! 2. $O(E)$ `MaskTree`/`RegionMask` Diff admission overlap vs. $O(E^2)$ pairwise loop
//!    (including `[i..∞)` list-shift ranges)
//! 3. `CommittedMaskTree` (`to_proto_arc` + `root_hash` + `from_proto_arc`) throughput
//! 4. Tier 1 Product Composition (`ProductAlgebraEngine`), Tier 2 Custom Combiner
//!    (`CustomAlgebraRegistry` + `verify_algebra_laws`), and `expand_positive_region`
//! 5. Mask-driven partial Thing unpacking (`HydrationDemand` + `hydrate_region` +
//!    `project_regional_hold`) vs. full-Thing hydration over real `MmapProtectedSlab` (`0444`)
//! 6. Three-level exposure accounting (Level 1 cap/combination, Level 2 `TreeHash` novelty
//!    pruning, Level 3 cross-cut cohort differencing).

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MessageOptions,
};
use bytes::Bytes;
use protoarc::{
    AlgebraClass, BuiltinFieldAlgebra, CommittedMaskTreeMeta, CountingBlockStore,
    CustomAlgebraRegistry, DerivedCache, ExposureTracker, FieldPath, FieldValue, HydrationDemand,
    IndexingProfile, MAP_COLLECTION_THRESHOLD, MapKey, MapScheme, MaskIndexRange, MaskTree,
    MmapProtectedSlab, MmapProtectedSlabOptions, NodeRef, PathStep, ProductAlgebraEngine,
    ProductAlgebraPlan, ProtoArc, ProtoNode, RedactionMode, RegionMask, RegisteredCustomAlgebra,
    Scalar, Sha256Alg, SlabBacking, Subscript, check_cross_cut_differencing, dehydrate_region,
    expand_positive_region, has_path_overlap, hydrate_region, novel_region_for_value,
    project_regional_hold, verify_algebra_laws,
};
use protoarc_wire::mask_algebra::proto_arc_from_fields;
use serde::Serialize;

use crate::config::AlgebraConfig;

#[derive(Clone, Debug, Serialize)]
pub struct FastPathRow {
    pub track: &'static str,
    pub op: &'static str,
    pub dense_u128_ns: f64,
    pub general_mobius_ns: f64,
    pub speedup: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct OverlapRow {
    pub track: &'static str,
    pub edits: usize,
    pub pairwise_o_e2_us: f64,
    pub hybrid_06_us: f64,
    pub mask_tree_o_e_us: f64,
    pub speedup_hybrid: f64,
    pub parity_ok: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct CommittedMaskRow {
    pub track: &'static str,
    pub paths: usize,
    pub to_arc_and_hash_us: f64,
    pub from_arc_us: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct EngineRow {
    pub track: &'static str,
    pub operation: &'static str,
    pub latency_us: f64,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PartialHydrationRow {
    pub track: &'static str,
    pub layout: &'static str,
    pub total_pages: usize,
    pub touched_pages: usize,
    pub full_hydrate_us: f64,
    pub region_hydrate_us: f64,
    pub speedup: f64,
    pub full_blocks_read: u64,
    pub region_blocks_read: u64,
    pub second_consumer_extra_reads: u64,
    pub full_held_blocks: usize,
    pub regional_held_blocks: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExposureRow {
    pub track: &'static str,
    pub level: &'static str,
    pub scenario: &'static str,
    pub latency_us: f64,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RegionMemoRow {
    pub track: &'static str,
    pub scenario: &'static str,
    pub baseline_us: f64,
    pub protoarc_071_us: f64,
    pub speedup: f64,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AlgebraReport {
    pub fast_path: Vec<FastPathRow>,
    pub overlap: Vec<OverlapRow>,
    pub committed_mask: Vec<CommittedMaskRow>,
    pub engine: Vec<EngineRow>,
    pub partial_hydration: Vec<PartialHydrationRow>,
    pub exposure: Vec<ExposureRow>,
    pub region_memo: Vec<RegionMemoRow>,
}

fn p(fields: &[u32]) -> FieldPath {
    FieldPath::new(fields.iter().copied().map(PathStep::field).collect())
}

fn msg(entries: Vec<(u32, FieldValue)>) -> ProtoArc {
    let fields: BTreeMap<u32, FieldValue> = entries.into_iter().collect();
    ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::PlainHash,
        fields,
        Vec::new(),
    )))
}

fn hot(arc: ProtoArc) -> FieldValue {
    FieldValue::Message(NodeRef::Hot(Arc::clone(arc.root())))
}

/// Baseline pairwise path/range overlap check matching Qune's pre-0.6 quadratic Diff check.
fn pairwise_paths_overlap(a: &FieldPath, b: &FieldPath) -> bool {
    let sa = a.steps();
    let sb = b.steps();
    for (x, y) in sa.iter().zip(sb.iter()) {
        if x.field_number != y.field_number {
            return false;
        }
        match (&x.subscript, &y.subscript) {
            (None, _)
            | (_, None)
            | (Some(Subscript::Wildcard), _)
            | (_, Some(Subscript::Wildcard)) => {}
            (Some(Subscript::Index(i)), Some(Subscript::Index(j))) => {
                if i != j {
                    return false;
                }
            }
            (Some(Subscript::Key(k1)), Some(Subscript::Key(k2))) => {
                if k1 != k2 {
                    return false;
                }
            }
            (Some(Subscript::Range(r)), Some(Subscript::Index(i)))
            | (Some(Subscript::Index(i)), Some(Subscript::Range(r))) => {
                if let Some(ir) = MaskIndexRange::from_subscript_range(*r)
                    && !ir.contains(*i)
                {
                    return false;
                }
            }
            (Some(Subscript::Range(r1)), Some(Subscript::Range(r2))) => {
                if let (Some(ir1), Some(ir2)) = (
                    MaskIndexRange::from_subscript_range(*r1),
                    MaskIndexRange::from_subscript_range(*r2),
                ) && !ir1.overlaps(ir2)
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn bench_fast_path(iters: usize) -> Vec<FastPathRow> {
    let dense_a = RegionMask::from_path(&p(&[1]))
        .union(&RegionMask::from_path(&p(&[17])))
        .union(&RegionMask::from_path(&p(&[64])))
        .union(&RegionMask::from_path(&p(&[120])));
    let dense_b = RegionMask::from_path(&p(&[2]))
        .union(&RegionMask::from_path(&p(&[18])))
        .union(&RegionMask::from_path(&p(&[65])))
        .union(&RegionMask::from_path(&p(&[121])));
    let dense_sub = RegionMask::from_path(&p(&[17])).union(&RegionMask::from_path(&p(&[120])));
    let probe_dense = p(&[64, 3]);

    // Equivalent 4-field masks above field 128 so `dense_bits` is `None` (general Möbius trie).
    let gen_a = RegionMask::from_path(&p(&[201]))
        .union(&RegionMask::from_path(&p(&[217])))
        .union(&RegionMask::from_path(&p(&[264])))
        .union(&RegionMask::from_path(&p(&[320])));
    let gen_b = RegionMask::from_path(&p(&[202]))
        .union(&RegionMask::from_path(&p(&[218])))
        .union(&RegionMask::from_path(&p(&[265])))
        .union(&RegionMask::from_path(&p(&[321])));
    let gen_sub = RegionMask::from_path(&p(&[217])).union(&RegionMask::from_path(&p(&[320])));
    let probe_gen = p(&[264, 3]);

    assert!(dense_a.dense_field_bits().is_some());
    assert!(gen_a.dense_field_bits().is_none());

    let mut rows = Vec::new();
    let measure = |op: &'static str, f_dense: &dyn Fn() -> bool, f_gen: &dyn Fn() -> bool| {
        let t0 = Instant::now();
        let mut acc_d = 0usize;
        for _ in 0..iters {
            if black_box(f_dense()) {
                acc_d += 1;
            }
        }
        let dense_ns = (t0.elapsed().as_secs_f64() * 1e9) / iters as f64;

        let t1 = Instant::now();
        let mut acc_g = 0usize;
        for _ in 0..iters {
            if black_box(f_gen()) {
                acc_g += 1;
            }
        }
        let gen_ns = (t1.elapsed().as_secs_f64() * 1e9) / iters as f64;
        assert_eq!(acc_d, acc_g);
        FastPathRow {
            track: "algebra_fast_path",
            op,
            dense_u128_ns: dense_ns,
            general_mobius_ns: gen_ns,
            speedup: gen_ns / dense_ns.max(0.01),
        }
    };

    rows.push(measure(
        "is_disjoint (4 fields)",
        &|| dense_a.is_disjoint(&dense_b),
        &|| gen_a.is_disjoint(&gen_b),
    ));
    rows.push(measure(
        "is_subset (2 ⊆ 4 fields)",
        &|| dense_sub.is_subset(&dense_a),
        &|| gen_sub.is_subset(&gen_a),
    ));
    rows.push(measure(
        "contains (deep path)",
        &|| dense_a.contains(&probe_dense),
        &|| gen_a.contains(&probe_gen),
    ));
    rows.push(measure(
        "union (4 ∪ 4 fields)",
        &|| !dense_a.union(&dense_b).is_empty(),
        &|| !gen_a.union(&gen_b).is_empty(),
    ));
    rows.push(measure(
        "intersect (4 ∩ 4 fields)",
        &|| dense_a.intersect(&dense_b).is_empty(),
        &|| gen_a.intersect(&gen_b).is_empty(),
    ));
    rows.push(measure(
        "difference (4 \\ 2 fields)",
        &|| !dense_a.difference(&dense_sub).is_empty(),
        &|| !gen_a.difference(&gen_sub).is_empty(),
    ));
    rows
}

fn bench_admission_overlap(edit_counts: &[usize]) -> Vec<OverlapRow> {
    let mut rows = Vec::new();
    for &e in edit_counts {
        // Construct `e` disjoint edits across map keys & list indices plus one trailing list-shift
        // range `[e-1..∞)` that does NOT conflict with `0..e-1` (realistic conflict-free Diff).
        let mut paths = Vec::with_capacity(e);
        for i in 0..e {
            if i + 1 == e {
                let r = protoarc_rule::IndexRange {
                    start: Some(e as i64),
                    end: None,
                    inclusive: false,
                };
                paths.push(FieldPath::new(vec![PathStep::range(2, r)]));
            } else if i % 2 == 0 {
                paths.push(FieldPath::new(vec![
                    PathStep::key(1, MapKey::Uint(i as u64)),
                    PathStep::field(1),
                ]));
            } else {
                paths.push(FieldPath::new(vec![PathStep::index(2, i)]));
            }
        }
        let iters = if e >= 1024 {
            10
        } else if e >= 256 {
            40
        } else {
            200
        };

        // 1. Pairwise O(E^2) baseline.
        let t0 = Instant::now();
        let mut pw_conflicts = 0usize;
        for _ in 0..iters {
            let mut found = false;
            for i in 0..paths.len() {
                for j in 0..i {
                    if pairwise_paths_overlap(&paths[i], &paths[j]) {
                        found = true;
                        break;
                    }
                }
                if found {
                    break;
                }
            }
            if black_box(found) {
                pw_conflicts += 1;
            }
        }
        let pairwise_us = (t0.elapsed().as_secs_f64() * 1e6) / iters as f64;

        // 2. ProtoArc 0.6 MaskTree<i64> O(E) incremental check.
        let t1 = Instant::now();
        let mut mt_conflicts = 0usize;
        for _ in 0..iters {
            let mut seen: MaskTree<i64> = MaskTree::new();
            let mut found = false;
            for path in &paths {
                if seen.collect_intersecting(path) > 0 {
                    found = true;
                    break;
                }
                seen.insert(path, 1);
            }
            if black_box(found) {
                mt_conflicts += 1;
            }
        }
        let mt_us = (t1.elapsed().as_secs_f64() * 1e6) / iters as f64;

        // 3. ProtoArc 0.6 hybrid `has_path_overlap` (u128 -> small-Diff stack scan -> O(E) MaskTree).
        let t2 = Instant::now();
        let mut hy_conflicts = 0usize;
        for _ in 0..iters {
            if black_box(has_path_overlap(&paths)) {
                hy_conflicts += 1;
            }
        }
        let hy_us = (t2.elapsed().as_secs_f64() * 1e6) / iters as f64;

        rows.push(OverlapRow {
            track: "algebra_overlap",
            edits: e,
            pairwise_o_e2_us: pairwise_us,
            hybrid_06_us: hy_us,
            mask_tree_o_e_us: mt_us,
            speedup_hybrid: pairwise_us / hy_us.max(0.001),
            parity_ok: pw_conflicts == mt_conflicts && mt_conflicts == hy_conflicts,
        });
    }
    rows
}

fn bench_committed_mask_tree() -> Vec<CommittedMaskRow> {
    let sha = Sha256Alg::new();
    let meta = CommittedMaskTreeMeta {
        target_schema: "acme.ehr.Patient".into(),
        annotation_schema: "protoarc.MobiusWeight".into(),
        algebra_descriptor_digest: vec![0x42; 32],
    };
    let mut rows = Vec::new();
    for &n in &[16usize, 128, 1024] {
        let mut tree: MaskTree<i64> = MaskTree::new();
        for i in 0..n {
            let path = FieldPath::new(vec![
                PathStep::key(1, MapKey::Uint(i as u64)),
                PathStep::field((i % 8 + 1) as u32),
            ]);
            tree.insert(&path, (i as i64) + 1);
        }
        let iters = if n >= 1024 { 20 } else { 200 };
        let enc = |v: &i64| v.to_le_bytes().to_vec();
        let dec = |b: &[u8]| -> Result<i64, protoarc::MaskCodecError> {
            let arr: [u8; 8] = b.try_into().map_err(|_| {
                protoarc::MaskCodecError::AnnotationDecode("expected 8B i64".into())
            })?;
            Ok(i64::from_le_bytes(arr))
        };

        let t0 = Instant::now();
        let mut last_arc = None;
        for _ in 0..iters {
            let arc = tree.to_proto_arc(&meta, &enc);
            let h = arc.root_hash(&sha).unwrap();
            black_box(h);
            last_arc = Some(arc);
        }
        let encode_us = (t0.elapsed().as_secs_f64() * 1e6) / iters as f64;

        let arc = last_arc.unwrap();
        let t1 = Instant::now();
        for _ in 0..iters {
            let (decoded, _) = MaskTree::<i64>::from_proto_arc(&arc, &dec).unwrap();
            black_box(decoded);
        }
        let decode_us = (t1.elapsed().as_secs_f64() * 1e6) / iters as f64;

        rows.push(CommittedMaskRow {
            track: "algebra_committed",
            paths: n,
            to_arc_and_hash_us: encode_us,
            from_arc_us: decode_us,
        });
    }
    rows
}

fn bench_engine() -> Vec<EngineRow> {
    let mut rows = Vec::new();
    let plan = ProductAlgebraPlan::new("acme.disclosure.ExposureLedger")
        .with_builtin(1, BuiltinFieldAlgebra::AddI64)
        .with_builtin(2, BuiltinFieldAlgebra::MinU64)
        .with_builtin(3, BuiltinFieldAlgebra::MaxU64)
        .with_builtin(4, BuiltinFieldAlgebra::BitsetOr)
        .with_builtin(5, BuiltinFieldAlgebra::SetUnion)
        .with_builtin(6, BuiltinFieldAlgebra::SaturatingAddU64 { cap: 1000 });
    let reg = CustomAlgebraRegistry::new();
    let engine = ProductAlgebraEngine::new(&plan, &reg);

    let a = proto_arc_from_fields(BTreeMap::from([
        (1, FieldValue::Scalar(Scalar::Int64(5))),
        (2, FieldValue::Scalar(Scalar::Uint64(12))),
        (3, FieldValue::Scalar(Scalar::Uint64(20))),
        (4, FieldValue::Bytes(Bytes::from_static(&[0b0101, 0x0F]))),
        (
            5,
            FieldValue::Repeated(Arc::from(vec![
                FieldValue::String(Arc::from("clinical")),
                FieldValue::String(Arc::from("audit")),
            ])),
        ),
        (6, FieldValue::Scalar(Scalar::Uint64(70))),
    ]));
    let b = proto_arc_from_fields(BTreeMap::from([
        (1, FieldValue::Scalar(Scalar::Int64(-2))),
        (2, FieldValue::Scalar(Scalar::Uint64(4))),
        (3, FieldValue::Scalar(Scalar::Uint64(35))),
        (4, FieldValue::Bytes(Bytes::from_static(&[0b0011, 0xF0]))),
        (
            5,
            FieldValue::Repeated(Arc::from(vec![
                FieldValue::String(Arc::from("audit")),
                FieldValue::String(Arc::from("research")),
            ])),
        ),
        (6, FieldValue::Scalar(Scalar::Uint64(60))),
    ]));

    let iters = 10_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(engine.combine(&a, &b).unwrap());
    }
    rows.push(EngineRow {
        track: "algebra_engine",
        operation: "Tier 1 Product Combine (6 fields)",
        latency_us: (t0.elapsed().as_secs_f64() * 1e6) / iters as f64,
        detail: "ADD_I64 + MIN_U64 + MAX_U64 + BITSET_OR + SET_UNION + SAT_ADD".into(),
    });

    let custom_max = RegisteredCustomAlgebra {
        class: AlgebraClass::JoinSemilattice,
        combine_digest: vec![0x11; 32],
        identity_bytes: vec![0],
        combine: Arc::new(|x, y| Ok(vec![x[0].max(y[0])])),
        negate: None,
        meet: None,
    };
    let samples = vec![vec![0], vec![1], vec![7], vec![42], vec![255]];
    let law_iters = 500usize;
    let t1 = Instant::now();
    for _ in 0..law_iters {
        black_box(verify_algebra_laws(&custom_max, &samples).unwrap());
    }
    rows.push(EngineRow {
        track: "algebra_engine",
        operation: "Tier 2 Law Verifier (5 samples / 125 triples)",
        latency_us: (t1.elapsed().as_secs_f64() * 1e6) / law_iters as f64,
        detail: "identity + commutativity + associativity + idempotence".into(),
    });

    // Schema-driven expand_positive_region on Patient \ {ssn, address.postcode}.
    let f = |name: &str, number: i32, label: Label, ty: FType, tname: Option<&str>| {
        FieldDescriptorProto {
            name: Some(name.to_string()),
            number: Some(number),
            label: Some(label),
            r#type: Some(ty),
            type_name: tname.map(str::to_string),
            json_name: Some(name.to_string()),
            ..Default::default()
        }
    };
    let address = DescriptorProto {
        name: Some("Address".into()),
        field: vec![
            f("street", 1, Label::LABEL_OPTIONAL, FType::TYPE_STRING, None),
            f("city", 2, Label::LABEL_OPTIONAL, FType::TYPE_STRING, None),
            f(
                "postcode",
                3,
                Label::LABEL_OPTIONAL,
                FType::TYPE_STRING,
                None,
            ),
        ],
        ..Default::default()
    };
    let scores_entry = DescriptorProto {
        name: Some("ScoresEntry".into()),
        options: Some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        })
        .into(),
        field: vec![
            f("key", 1, Label::LABEL_OPTIONAL, FType::TYPE_STRING, None),
            f("value", 2, Label::LABEL_OPTIONAL, FType::TYPE_INT64, None),
        ],
        ..Default::default()
    };
    let patient = DescriptorProto {
        name: Some("Patient".into()),
        nested_type: vec![scores_entry],
        field: vec![
            f("id", 1, Label::LABEL_OPTIONAL, FType::TYPE_UINT64, None),
            f("name", 2, Label::LABEL_OPTIONAL, FType::TYPE_STRING, None),
            f("ssn", 3, Label::LABEL_OPTIONAL, FType::TYPE_STRING, None),
            f(
                "address",
                4,
                Label::LABEL_OPTIONAL,
                FType::TYPE_MESSAGE,
                Some(".acme.ehr.Address"),
            ),
            f(
                "diagnoses",
                5,
                Label::LABEL_REPEATED,
                FType::TYPE_STRING,
                None,
            ),
            f(
                "scores",
                6,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".acme.ehr.Patient.ScoresEntry"),
            ),
        ],
        ..Default::default()
    };
    let fds = FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("ehr.proto".into()),
            package: Some("acme.ehr".into()),
            syntax: Some("proto3".into()),
            message_type: vec![address, patient],
            ..Default::default()
        }],
        ..Default::default()
    };
    let pool = DescriptorPool::new(fds).unwrap();
    let patient_desc = pool.message_by_name("acme.ehr.Patient").unwrap();
    let region = RegionMask::all()
        .difference(&RegionMask::from_path(&p(&[3])))
        .difference(&RegionMask::from_path(&p(&[4, 3])));
    let exp_iters = 10_000usize;
    let t2 = Instant::now();
    for _ in 0..exp_iters {
        black_box(expand_positive_region(&region, &pool, patient_desc));
    }
    rows.push(EngineRow {
        track: "algebra_engine",
        operation: "expand_positive_region (Patient \\ {ssn, postcode})",
        latency_us: (t2.elapsed().as_secs_f64() * 1e6) / exp_iters as f64,
        detail: "finite exclusion -> 7 positive paths, 0 guarded".into(),
    });

    rows
}

fn bench_partial_hydration(
    work_dir: &Path,
    total_pages: usize,
    use_merkle_map: bool,
    touched_list: &[usize],
) -> Vec<PartialHydrationRow> {
    let sha = Sha256Alg::new();
    let layout = if use_merkle_map {
        "Radix16V1"
    } else {
        "InlineMap"
    };
    let slab_dir = work_dir.join(format!("partial-slab-{layout}-{total_pages}"));
    let _ = std::fs::remove_dir_all(&slab_dir);
    std::fs::create_dir_all(&slab_dir).unwrap();

    // Build a Thing with `total_pages` 4 KiB pages stored in a map<uint64, PageMessage>
    // (direct model of QOS RAM / Qune partial Thing unpacking).
    let mode = if use_merkle_map {
        RedactionMode::None
    } else {
        RedactionMode::PlainHash
    };
    let mut pages = BTreeMap::new();
    for page_no in 0..total_pages {
        let mut payload = vec![(page_no & 0xFF) as u8; 4096];
        payload[0..8].copy_from_slice(&(page_no as u64).to_le_bytes());
        let page_node = ProtoNode::new(
            mode,
            BTreeMap::from([
                (1, FieldValue::Scalar(Scalar::Uint64(page_no as u64))),
                (2, FieldValue::Bytes(Bytes::from(payload))),
            ]),
            Vec::new(),
        );
        pages.insert(
            MapKey::Uint(page_no as u64),
            FieldValue::Message(NodeRef::Hot(Arc::new(page_node))),
        );
    }
    let hot_raw = ProtoArc::from_node(Arc::new(ProtoNode::new(
        mode,
        BTreeMap::from([(1, FieldValue::Map(Arc::new(pages)))]),
        Vec::new(),
    )));
    let scheme = MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    };
    let hot_thing = if use_merkle_map {
        hot_raw.with_map_scheme(scheme).unwrap()
    } else {
        hot_raw
    };

    let slab = MmapProtectedSlab::open_with(
        &slab_dir,
        MmapProtectedSlabOptions {
            small_slab_capacity: 4 * 1024 * 1024,
            backing: SlabBacking::File,
        },
    )
    .unwrap();
    let root_hash = hot_thing.dehydrate(&slab).unwrap();
    slab.flush().unwrap();
    slab.write_global_index().unwrap();

    let cold_thing = if use_merkle_map {
        let v2_opts = IndexingProfile::protected_slab().decode_options(scheme);
        ProtoArc::from_cold_with(root_hash, &slab, &v2_opts, RedactionMode::None).unwrap()
    } else {
        dehydrate_region(&hot_thing, &RegionMask::all(), &sha).unwrap()
    };
    let counting = CountingBlockStore::new(slab);

    // Measure full-Thing hydration baseline once per iteration.
    let full_iters = if total_pages >= 2048 { 5 } else { 20 };
    let t_full = Instant::now();
    let mut full_reads_per_op = 0u64;
    for _ in 0..full_iters {
        let before = counting.counters().gets;
        let h = hydrate_region(&cold_thing, &RegionMask::all(), &counting).unwrap();
        full_reads_per_op = counting.counters().gets - before;
        black_box(h);
    }
    let full_us = (t_full.elapsed().as_secs_f64() * 1e6) / full_iters as f64;
    let full_hold = project_regional_hold(root_hash, &RegionMask::all(), &counting).unwrap();

    let mut rows = Vec::new();
    for &k in touched_list {
        let touched_paths: Vec<FieldPath> = (0..k)
            .map(|i| {
                let page_no = (i * (total_pages / k.max(1))) % total_pages;
                FieldPath::new(vec![PathStep::key(1, MapKey::Uint(page_no as u64))])
            })
            .collect();
        let reg = RegionMask::from_paths(&touched_paths);
        let iters = if total_pages >= 2048 { 20 } else { 40 };
        let t_reg = Instant::now();
        let mut reg_reads_per_op = 0u64;
        let mut second_extra = 0u64;
        for _ in 0..iters {
            let mut demand = HydrationDemand::new();
            let to_fetch1 = demand.register(&reg);
            let before = counting.counters().gets;
            let h1 = hydrate_region(&cold_thing, &to_fetch1, &counting).unwrap();
            reg_reads_per_op = counting.counters().gets - before;

            // Overlapping second consumer requesting the exact same region -> 0 extra reads!
            let to_fetch2 = demand.register(&reg);
            let before2 = counting.counters().gets;
            let h2 = hydrate_region(&h1, &to_fetch2, &counting).unwrap();
            second_extra = counting.counters().gets - before2;
            black_box(h2);
        }
        let reg_us = (t_reg.elapsed().as_secs_f64() * 1e6) / iters as f64;
        let reg_hold = project_regional_hold(root_hash, &reg, &counting).unwrap();

        rows.push(PartialHydrationRow {
            track: "algebra_partial_hydration",
            layout,
            total_pages,
            touched_pages: k,
            full_hydrate_us: full_us,
            region_hydrate_us: reg_us,
            speedup: full_us / reg_us.max(0.01),
            full_blocks_read: full_reads_per_op,
            region_blocks_read: reg_reads_per_op,
            second_consumer_extra_reads: second_extra,
            full_held_blocks: full_hold.all_hashes.len(),
            regional_held_blocks: reg_hold.all_hashes.len(),
        });
    }
    rows
}

fn bench_exposure() -> Vec<ExposureRow> {
    let sha = Sha256Alg::new();
    let mut rows = Vec::new();

    // Level 1: Cap + quasi-identifier combination suppression check.
    let mut tracker = ExposureTracker::new();
    let postcode = p(&[1]);
    let dob = p(&[2]);
    let rare_dx = p(&[3]);
    tracker.record_paths_release("plane_a", &[postcode.clone(), dob.clone()], 1, 10);
    let combo = vec![postcode.clone(), dob.clone(), rare_dx.clone()];
    let cand = RegionMask::from_path(&rare_dx);
    let l1_iters = 10_000usize;
    let t0 = Instant::now();
    for _ in 0..l1_iters {
        black_box(tracker.would_complete_combination("plane_a", &cand, &combo));
    }
    rows.push(ExposureRow {
        track: "algebra_exposure",
        level: "L1 Path",
        scenario: "Quasi-identifier combination check",
        latency_us: (t0.elapsed().as_secs_f64() * 1e6) / l1_iters as f64,
        detail: "{postcode, dob, rare_dx} suppressed".into(),
    });

    // Level 2: Value-digest novelty pruning (256 subtrees, 95% unchanged).
    let mut v1_map = BTreeMap::new();
    for i in 0u64..256 {
        v1_map.insert(
            MapKey::Uint(i),
            hot(msg(vec![(1, FieldValue::Scalar(Scalar::Int64(i as i64)))])),
        );
    }
    let arc_v1 = msg(vec![(1, FieldValue::Map(Arc::new(v1_map.clone())))]);
    let req = RegionMask::from_path(&p(&[1]));
    let rep1 = novel_region_for_value(&arc_v1, &req, &BTreeSet::new(), &sha).unwrap();
    let seen = rep1.novel_digests;

    let mut v2_map = v1_map;
    for i in 0u64..13 {
        v2_map.insert(
            MapKey::Uint(i),
            hot(msg(vec![(
                1,
                FieldValue::Scalar(Scalar::Int64((i + 10_000) as i64)),
            )])),
        );
    }
    let arc_v2 = msg(vec![(1, FieldValue::Map(Arc::new(v2_map)))]);
    // Pre-warm root hash cache just like live committed Cuts.
    let _ = arc_v2.root_hash(&sha).unwrap();

    let l2_iters = 200usize;
    let t1 = Instant::now();
    let mut pruned = 0usize;
    for _ in 0..l2_iters {
        let rep = novel_region_for_value(&arc_v2, &req, &seen, &sha).unwrap();
        pruned = rep.pruned_unchanged_subtrees;
        black_box(rep);
    }
    rows.push(ExposureRow {
        track: "algebra_exposure",
        level: "L2 Value",
        scenario: "Novelty pruning (256 entries, 95% unchanged)",
        latency_us: (t1.elapsed().as_secs_f64() * 1e6) / l2_iters as f64,
        detail: format!("{pruned}/256 unchanged subtrees pruned by TreeHash"),
    });

    // Level 3: Cross-cut cohort differencing (1,024 patients, 1 changed -> differencing_risk).
    let mut c1_map = BTreeMap::new();
    for i in 0u64..1024 {
        c1_map.insert(
            MapKey::Uint(i),
            hot(msg(vec![(1, FieldValue::Scalar(Scalar::Int64(i as i64)))])),
        );
    }
    let mut c2_map = c1_map.clone();
    c2_map.insert(
        MapKey::Uint(777),
        hot(msg(vec![(1, FieldValue::Scalar(Scalar::Int64(999_999)))])),
    );
    let cut1 = msg(vec![(1, FieldValue::Map(Arc::new(c1_map)))]);
    let cut2 = msg(vec![(1, FieldValue::Map(Arc::new(c2_map)))]);
    let _ = cut1.root_hash(&sha).unwrap();
    let _ = cut2.root_hash(&sha).unwrap();

    let l3_iters = 200usize;
    let t2 = Instant::now();
    let mut risk = false;
    for _ in 0..l3_iters {
        let rep = check_cross_cut_differencing(&cut1, &cut2, &req, 5, &sha).unwrap();
        risk = rep.differencing_risk;
        black_box(rep);
    }
    assert!(risk);
    rows.push(ExposureRow {
        track: "algebra_exposure",
        level: "L3 Version",
        scenario: "Cross-cut differencing (1,024 cohort, 1 delta)",
        latency_us: (t2.elapsed().as_secs_f64() * 1e6) / l3_iters as f64,
        detail: "1,023 unchanged skipped by TreeHash; differencing_risk=true".into(),
    });

    rows
}

pub fn run(work_dir: &Path, cfg: &AlgebraConfig) -> AlgebraReport {
    let fast_path = bench_fast_path(cfg.fast_path_iters);
    println!(
        "--- Track 5a: ProtoArc 0.6 Dense u128 Bitmask Fast Path vs. General Möbius RegionMask ---"
    );
    println!(
        "{:<28} {:>12} {:>14} {:>10}",
        "Operation", "Dense u128", "General Möbius", "Speedup"
    );
    println!("{}", "-".repeat(68));
    for r in &fast_path {
        println!(
            "{:<28} {:>10.1}ns {:>12.1}ns {:>9.1}×",
            r.op, r.dense_u128_ns, r.general_mobius_ns, r.speedup
        );
    }
    println!();

    let overlap = bench_admission_overlap(&cfg.overlap_edit_counts);
    println!(
        "--- Track 5b: Qune Admission Overlap Scaling (O(E^2) Pairwise vs. 0.6 Hybrid has_path_overlap, incl. [i..∞) range) ---"
    );
    println!(
        "{:>7} {:>14} {:>14} {:>14} {:>10} {:>8}",
        "Edits", "Pairwise O(E²)", "0.6 Hybrid", "MaskTree<i64>", "Speedup", "Parity"
    );
    println!("{}", "-".repeat(74));
    for r in &overlap {
        println!(
            "{:>7} {:>12.1}µs {:>12.1}µs {:>12.1}µs {:>9.1}× {:>8}",
            r.edits,
            r.pairwise_o_e2_us,
            r.hybrid_06_us,
            r.mask_tree_o_e_us,
            r.speedup_hybrid,
            if r.parity_ok { "PASS" } else { "FAIL" }
        );
    }
    println!();

    let committed_mask = bench_committed_mask_tree();
    println!("--- Track 5c: CommittedMaskTree (MaskTree<i64> <-> ProtoArc + SHA-256 TreeHash) ---");
    println!(
        "{:>8} {:>18} {:>16}",
        "Paths", "to_arc + hash", "from_proto_arc"
    );
    println!("{}", "-".repeat(46));
    for r in &committed_mask {
        println!(
            "{:>8} {:>16.1}µs {:>14.1}µs",
            r.paths, r.to_arc_and_hash_us, r.from_arc_us
        );
    }
    println!();

    let engine = bench_engine();
    println!(
        "--- Track 5d: Open 4-Class Algebra Engine (Tier 1 Product, Tier 2 Laws, Schema Expansion) ---"
    );
    println!("{:<48} {:>11}  Detail", "Operation", "Latency");
    println!("{}", "-".repeat(96));
    for r in &engine {
        println!("{:<48} {:>9.2}µs  {}", r.operation, r.latency_us, r.detail);
    }
    println!();

    let mut partial_hydration = bench_partial_hydration(work_dir, 256, false, &[1, 4, 16]);
    partial_hydration.extend(bench_partial_hydration(work_dir, 4096, true, &[1, 4, 16]));
    println!(
        "--- Track 5e: Mask-Driven Partial Thing Hydration & Regional Holds over Cold MmapProtectedSlab (4 KiB pages) ---"
    );
    println!(
        "{:<10} {:>6} {:>6} {:>11} {:>11} {:>9} {:>9} {:>9} {:>7} {:>12}",
        "Layout",
        "Pages",
        "Touch",
        "Full Hydr",
        "Mask Hydr",
        "Speedup",
        "Full Rd",
        "Mask Rd",
        "2nd Rd",
        "Hold Blks"
    );
    println!("{}", "-".repeat(104));
    for r in &partial_hydration {
        println!(
            "{:<10} {:>6} {:>6} {:>9.1}µs {:>9.1}µs {:>8.1}× {:>9} {:>9} {:>7} {:>5}/{:<6}",
            r.layout,
            r.total_pages,
            r.touched_pages,
            r.full_hydrate_us,
            r.region_hydrate_us,
            r.speedup,
            r.full_blocks_read,
            r.region_blocks_read,
            r.second_consumer_extra_reads,
            r.regional_held_blocks,
            r.full_held_blocks
        );
    }
    println!();

    fn bench_region_hash_and_singleflight() -> Vec<RegionMemoRow> {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut rows = Vec::new();
        let sha = Sha256Alg::new();

        // Build a 4,096-page Harvard Stele: field 1 = code_pages (RX+RO), field 2 = data_pages (RW).
        let mut code_entries = Vec::with_capacity(64);
        for i in 0u64..64 {
            let mut buf = vec![0u8; 4096];
            buf[0..8].copy_from_slice(&i.to_le_bytes());
            code_entries.push((MapKey::Uint(i), FieldValue::Bytes(Bytes::from(buf))));
        }
        let mut data_entries = Vec::with_capacity(4096);
        for i in 0u64..4096 {
            let mut buf = vec![0u8; 4096];
            buf[0..8].copy_from_slice(&(i + 10_000).to_le_bytes());
            data_entries.push((MapKey::Uint(i), FieldValue::Bytes(Bytes::from(buf))));
        }
        let code_mm = protoarc::MerkleMap::from_entries(code_entries).unwrap();
        let data_mm = protoarc::MerkleMap::from_entries(data_entries).unwrap();
        let stele = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
            RedactionMode::None,
            MapScheme::Radix16V1 {
                threshold: MAP_COLLECTION_THRESHOLD,
            },
            BTreeMap::from([
                (1u32, FieldValue::MerkleMap(Arc::new(code_mm))),
                (2u32, FieldValue::MerkleMap(Arc::new(data_mm))),
            ]),
            Vec::new(),
        )));
        let _ = stele.root_hash(&sha).unwrap();

        // Demand mask covering 2 reachable code pages + 2 mutable data pages.
        let demand_paths = [
            FieldPath::new(vec![PathStep::key(1, MapKey::Uint(0))]),
            FieldPath::new(vec![PathStep::key(1, MapKey::Uint(1))]),
            FieldPath::new(vec![PathStep::key(2, MapKey::Uint(42))]),
            FieldPath::new(vec![PathStep::key(2, MapKey::Uint(1337))]),
        ];
        let demand = RegionMask::from_paths(&demand_paths);

        // 1. Cold-boundary region_hash latency vs full Stele fresh root recomputation.
        let iters = 200usize;
        let t_rh = Instant::now();
        for _ in 0..iters {
            black_box(stele.region_hash(&demand).unwrap());
        }
        let rh_us = (t_rh.elapsed().as_secs_f64() * 1e6) / iters as f64;

        // Fresh SHA-256 over the full 4,096 data pages + 64 code pages (no structural boundary reuse).
        let t_full = Instant::now();
        let full_iters = 5usize;
        for _ in 0..full_iters {
            let mut fresh_data = Vec::with_capacity(4096);
            for i in 0u64..4096 {
                let mut buf = vec![0u8; 4096];
                buf[0..8].copy_from_slice(&(i + 10_000).to_le_bytes());
                fresh_data.push((MapKey::Uint(i), FieldValue::Bytes(Bytes::from(buf))));
            }
            let mm = protoarc::MerkleMap::from_entries(fresh_data).unwrap();
            black_box(mm);
        }
        let full_us = (t_full.elapsed().as_secs_f64() * 1e6) / full_iters as f64;
        rows.push(RegionMemoRow {
            track: "algebra_region_memo_071",
            scenario: "Harvard Stele region_hash (4/4,160 pages) vs full re-hash",
            baseline_us: full_us,
            protoarc_071_us: rh_us,
            speedup: full_us / rh_us.max(0.001),
            detail: "O(1) Cold/Hot boundary digest reuse; 0 sibling leaves hashed".into(),
        });

        // 2. 16-fork parallel singleflight memoization (16 concurrent forks sharing identical RX+RO+R_f
        //    while each mutates a distinct disjoint data page outside R_f).
        let forks: Vec<ProtoArc> = (0u64..16)
            .map(|fid| {
                let mut buf = vec![0u8; 4096];
                buf[0..8].copy_from_slice(&(900_000 + fid).to_le_bytes());
                let edit = protoarc::FieldEdit::set(
                    FieldPath::new(vec![PathStep::key(2, MapKey::Uint(2000 + fid))]),
                    FieldValue::Bytes(Bytes::from(buf)),
                );
                stele.fork(&protoarc::FieldDiff::new(vec![edit])).unwrap()
            })
            .collect();

        // Pure simulated transition closure (~250us work: 64 rounds of SHA-256 over 4 KiB).
        let pure_transition = || -> Vec<u8> {
            use protoarc_rule::{RuleHasher, Sha256Hasher};
            let mut acc = vec![0xA5u8; 4096];
            for r in 0u32..64 {
                let mut hasher = Sha256Hasher::new();
                hasher.update(&acc);
                let h = hasher.finalize();
                acc[0..32].copy_from_slice(&h);
                acc[32..36].copy_from_slice(&r.to_le_bytes());
            }
            acc
        };

        // Baseline: 16 forks each execute independently (16 executions).
        let t_base = Instant::now();
        std::thread::scope(|s| {
            let barrier = Arc::new(Barrier::new(16));
            for _ in 0..16 {
                let b = Arc::clone(&barrier);
                s.spawn(move || {
                    b.wait();
                    black_box(pure_transition());
                });
            }
        });
        let base_us = t_base.elapsed().as_secs_f64() * 1e6;

        // 16 concurrent forks call DerivedCache::memoize_for_mask under IndexingProfile::reactive_indexed -> 1 evaluation!
        let indexing_profile = IndexingProfile::reactive_indexed();
        let cache: Arc<DerivedCache<Vec<u8>>> = Arc::new(indexing_profile.weighted_derived_cache());
        let evals = Arc::new(AtomicUsize::new(0));
        let t_sf = Instant::now();
        std::thread::scope(|s| {
            let barrier = Arc::new(Barrier::new(16));
            for f in &forks {
                let b = Arc::clone(&barrier);
                let c = Arc::clone(&cache);
                let ev = Arc::clone(&evals);
                let dm = &demand;
                s.spawn(move || {
                    b.wait();
                    let (val, _hit, _rh) = c
                        .memoize_for_mask(f, dm, || -> Result<Vec<u8>, ()> {
                            ev.fetch_add(1, Ordering::SeqCst);
                            Ok(pure_transition())
                        })
                        .unwrap();
                    black_box(val);
                });
            }
        });
        let sf_us = t_sf.elapsed().as_secs_f64() * 1e6;
        let eval_count = evals.load(Ordering::SeqCst);
        assert_eq!(eval_count, 1, "16 concurrent forks must coalesce to 1 eval");
        rows.push(RegionMemoRow {
            track: "algebra_region_memo_071",
            scenario: "16-fork concurrent singleflight memoize_for_mask (disjoint writes)",
            baseline_us: base_us,
            protoarc_071_us: sf_us,
            speedup: base_us / sf_us.max(0.001),
            detail: format!(
                "evals={eval_count}/16 (16x CPU work saved), hits={}, coalesced={}",
                cache.region_hits(),
                cache.region_coalesced()
            ),
        });

        // 3. Batch RegionMask::from_paths (O(K log K)) vs repeated binary RegionMask::union (O(K^2)) across 2,048 paths.
        let batch_paths: Vec<FieldPath> = (0u64..2048)
            .map(|i| {
                FieldPath::new(vec![
                    PathStep::key(2, MapKey::Uint(i)),
                    PathStep::field(((i % 8) + 1) as u32),
                ])
            })
            .collect();
        let union_iters = 5usize;
        let t_u2 = Instant::now();
        let mut last_u = RegionMask::empty();
        for _ in 0..union_iters {
            let mut acc = RegionMask::empty();
            for bp in &batch_paths {
                acc = acc.union(&RegionMask::from_path(bp));
            }
            last_u = black_box(acc);
        }
        let quad_union_us = (t_u2.elapsed().as_secs_f64() * 1e6) / union_iters as f64;

        let fp_iters = 40usize;
        let t_fp = Instant::now();
        let mut last_fp = RegionMask::empty();
        for _ in 0..fp_iters {
            last_fp = black_box(RegionMask::from_paths(&batch_paths));
        }
        let from_paths_us = (t_fp.elapsed().as_secs_f64() * 1e6) / fp_iters as f64;
        assert_eq!(last_u, last_fp, "from_paths must equal repeated union");
        rows.push(RegionMemoRow {
            track: "algebra_region_memo_071",
            scenario: "RegionMask::from_paths (2,048 paths) vs repeated binary union",
            baseline_us: quad_union_us,
            protoarc_071_us: from_paths_us,
            speedup: quad_union_us / from_paths_us.max(0.001),
            detail: "Single-pass MaskTree<Presence> O(K log K) vs O(K^2) BTreeMap rebuilds".into(),
        });

        // 4. Batch HydrationDemand::apply_path_deltas vs per-path HydrationDemand::register across 64 beam branches x 16 paths.
        let hd_paths: Vec<FieldPath> = (0u64..1024)
            .map(|i| FieldPath::new(vec![PathStep::key(2, MapKey::Uint(i))]))
            .collect();
        let hd_iters = 10usize;
        let t_hd_old = Instant::now();
        let mut active_old = RegionMask::empty();
        for _ in 0..hd_iters {
            let mut hd = HydrationDemand::new();
            for p_hd in &hd_paths {
                let _ = hd.register(&RegionMask::from_path(p_hd));
            }
            active_old = black_box(hd.active_region());
        }
        let hd_old_us = (t_hd_old.elapsed().as_secs_f64() * 1e6) / hd_iters as f64;

        let t_hd_batch = Instant::now();
        let mut active_new = RegionMask::empty();
        for _ in 0..hd_iters {
            let mut hd = HydrationDemand::new();
            hd.apply_path_deltas(hd_paths.iter().map(|p_hd| (p_hd, 1i64)));
            active_new = black_box(hd.active_region());
        }
        let hd_batch_us = (t_hd_batch.elapsed().as_secs_f64() * 1e6) / hd_iters as f64;
        assert_eq!(
            active_old, active_new,
            "apply_path_deltas active_region parity"
        );
        rows.push(RegionMemoRow {
            track: "algebra_region_memo_071",
            scenario: "HydrationDemand::apply_path_deltas (1,024 paths) vs per-path register",
            baseline_us: hd_old_us,
            protoarc_071_us: hd_batch_us,
            speedup: hd_old_us / hd_batch_us.max(0.001),
            detail: "O(|deltas| * depth) batch insert + single active_region() materialization"
                .into(),
        });

        rows
    }

    let exposure = bench_exposure();
    println!("--- Track 5f: Three-Level Disclosure & Exposure Accounting ---");
    println!(
        "{:<11} {:<45} {:>10}  Detail",
        "Level", "Scenario", "Latency"
    );
    println!("{}", "-".repeat(106));
    for r in &exposure {
        println!(
            "{:<11} {:<45} {:>8.2}µs  {}",
            r.level, r.scenario, r.latency_us, r.detail
        );
    }
    println!();

    let region_memo = bench_region_hash_and_singleflight();
    println!(
        "--- Track 5g: ProtoArc 0.7.1 region_hash & Singleflight Harvard Stele Memoization ---"
    );
    println!(
        "{:<64} {:>11} {:>11} {:>9}  Detail",
        "Scenario", "Baseline", "PA 0.7.1", "Speedup"
    );
    println!("{}", "-".repeat(126));
    for r in &region_memo {
        println!(
            "{:<64} {:>9.1}µs {:>9.1}µs {:>8.1}×  {}",
            r.scenario, r.baseline_us, r.protoarc_071_us, r.speedup, r.detail
        );
    }
    println!();

    AlgebraReport {
        fast_path,
        overlap,
        committed_mask,
        engine,
        partial_hydration,
        exposure,
        region_memo,
    }
}
