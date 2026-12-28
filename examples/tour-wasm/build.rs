// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

fn main() {
    protoarc_codegen::Build::new()
        .includes(["proto"])
        .protos([
            "tour_world.proto",
            "tour_telemetry.proto",
            "tour_sim_rollout.proto",
        ])
        .descriptor_set_name("tour.fds")
        .include_source_info(true)
        .compile_descriptor_set()
        .expect("compile ProtoArc tour schemas");
}
