// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=proto/conformance.proto");
    println!("cargo:rerun-if-changed=proto/opensafely_fixture.proto");
    println!("cargo:rerun-if-changed=../../../proto/protoarc/path.proto");

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let proto_dir = manifest_dir.join("proto");
    let root_proto_dir = manifest_dir.join("../../../proto");
    let vendored_inc = protoc_bin_vendored::include_path().expect("vendored include dir");
    let fds_path = out_dir.join("conformance.fds");

    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    let status = Command::new(&protoc)
        .arg("--include_imports")
        .arg(format!("--proto_path={}", proto_dir.display()))
        .arg(format!("--proto_path={}", root_proto_dir.display()))
        .arg(format!("--proto_path={}", vendored_inc.display()))
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg("conformance.proto")
        .arg("opensafely_fixture.proto")
        .status()
        .expect("run protoc");
    assert!(status.success(), "protoc failed");

    buffa_build::Config::new()
        .descriptor_set(&fds_path)
        .files(&["conformance.proto", "opensafely_fixture.proto"])
        .includes(&[
            proto_dir.as_path(),
            root_proto_dir.as_path(),
            vendored_inc.as_path(),
        ])
        .include_file("buffa_mod.rs")
        .preserve_unknown_fields(true)
        .compile()
        .expect("buffa-build compile");

    protoarc_codegen::Config::new()
        .descriptor_set(&fds_path)
        .packages(["protoarc.v04.conformance", "protoarc.opensafely"])
        .module_root("generated")
        .out_file(out_dir.join("protoarc_compiled_all.rs"))
        .compile_all()
        .expect("protoarc-codegen compile_all");
}
