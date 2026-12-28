// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

fn main() {
    protoarc_codegen::Build::new()
        .protos([
            "cstruct.proto",
            "dercert.proto",
            "guest.proto",
            "wireshark_http.proto",
        ])
        .includes(["proto"])
        .packages([
            "example.cstruct",
            "example.dercert",
            "example.guest",
            "example.net",
        ])
        .module_root("generated")
        .descriptor_set_name("arcstar_examples.fds")
        .buffa_include_file("buffa_mod.rs")
        .compile_all()
        .expect("protoarc-codegen build failed");
}
