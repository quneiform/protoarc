#[allow(clippy::all, non_camel_case_types)]
pub mod buffa_gen {
    include!(concat!(env!("OUT_DIR"), "/buffa_gen.rs"));
}

#[allow(clippy::all, non_camel_case_types, dead_code)]
mod protoarc_bench_gen {
    include!(concat!(env!("OUT_DIR"), "/protoarc_bench_gen.rs"));
}

pub use protoarc_bench_gen::ProtoArcCompiled;

pub mod alloc;
pub mod fixture;
pub mod runner;

#[cfg(test)]
mod tests {
    use protoarc::{
        Blake3Alg, BuffaTree, CompiledSchema, ProtoArc, RedactionMode, RootedTree, Sha256Alg,
        WireCodec, from_wire, from_wire_compiled, provisional_chunk_config,
    };
    use protoarc_rule::HasherAlg;

    use crate::fixture::{BenchShape, buffa_descriptor, build_fixture, profile_for};

    #[test]
    fn compiled_node_view_matches_dynamic_and_compiled_decoders_across_all_shapes_and_modes() {
        let profile = profile_for("S");
        let cfg = provisional_chunk_config();
        let sha = Sha256Alg::new();
        let blake3 = Blake3Alg::new();

        for shape in [BenchShape::Wide, BenchShape::Deep, BenchShape::Blob] {
            let buffa_schema = buffa_descriptor(shape.message_name());
            let compiled_schema =
                CompiledSchema::from_descriptor(buffa_schema.pool(), buffa_schema.descriptor())
                    .unwrap();
            let (sample, wire, _workload) = build_fixture(shape, profile);

            for (mode, alg) in [
                (RedactionMode::None, &sha as &dyn HasherAlg),
                (RedactionMode::PlainHash, &sha as &dyn HasherAlg),
                (RedactionMode::None, &blake3 as &dyn HasherAlg),
                (RedactionMode::PlainHash, &blake3 as &dyn HasherAlg),
            ] {
                let expected = sample.compiled_tree_hash_in(alg, &cfg, mode);
                let dyn_arc =
                    from_wire(buffa_schema.pool(), buffa_schema.descriptor(), &wire, mode).unwrap();
                let cmp_arc = from_wire_compiled(&compiled_schema, &wire, mode).unwrap();
                assert_eq!(
                    dyn_arc.root_hash(alg).unwrap(),
                    expected,
                    "{shape:?} ({mode:?}, {:?}): from_wire vs compiled NodeView",
                    alg.algorithm_id()
                );
                assert_eq!(
                    cmp_arc.root_hash(alg).unwrap(),
                    expected,
                    "{shape:?} ({mode:?}, {:?}): from_wire_compiled vs compiled NodeView",
                    alg.algorithm_id()
                );
            }

            let buffa_tree = BuffaTree::decode_wire(&buffa_schema, &wire).unwrap();
            let proto_arc = ProtoArc::decode_wire(&compiled_schema, &wire).unwrap();
            assert_eq!(
                buffa_tree.try_tree_hash().unwrap(),
                proto_arc.try_tree_hash().unwrap()
            );
            assert_eq!(
                sample.compiled_tree_hash_in(&sha, &cfg, RedactionMode::None),
                proto_arc.try_tree_hash().unwrap()
            );
        }
    }
}
