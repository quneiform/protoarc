// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

fn main() {
    protoarc_codegen::Build::new()
        .includes(["proto"])
        .protos(["padb_geo_ledger.proto"])
        .descriptor_set_name("padb_geo_ledger.fds")
        .include_source_info(true)
        .compile_descriptor_set()
        .expect("compile padb_geo_ledger.proto");
}
