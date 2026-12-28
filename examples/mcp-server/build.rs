// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

fn main() {
    protoarc_codegen::Build::new()
        .includes(["proto"])
        .protos(["mcp_notes.proto"])
        .descriptor_set_name("mcp_notes.fds")
        .include_source_info(true)
        .compile_descriptor_set()
        .expect("compile mcp_notes.proto");
}
