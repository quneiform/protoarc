//! Compiles the hand-written `.proto` fixtures the derive is held equal to, the way
//! `protoarc-wire/build.rs` compiles protoarc's own: vendored protoc writes a descriptor set
//! (with source info, so doc comments can be compared), and buffa-build generates Rust from it.

use std::path::PathBuf;
use std::process::Command;

const PROTO_FILES: &[&str] = &[
    "example/shapes/v1/color.proto",
    "example/shapes/v1/event.proto",
    "example/shapes/v1/inner.proto",
    "example/shapes/v1/lists.proto",
    "example/shapes/v1/optionals.proto",
    "example/shapes/v1/outer.proto",
    "example/shapes/v1/scalars.proto",
    "example/market/v1/band.proto",
    "example/market/v1/market.proto",
    "example/market/v1/mast.proto",
    "example/market/v1/pool.proto",
    "example/market/v1/reference.proto",
];

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    let proto_dir = manifest_dir.join("proto");

    println!("cargo:rerun-if-changed=build.rs");
    for rel in PROTO_FILES {
        println!("cargo:rerun-if-changed={}", proto_dir.join(rel).display());
    }

    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    let fds_path = out_dir.join("fixtures.fds");

    let output = Command::new(&protoc)
        .arg("--include_imports")
        .arg("--include_source_info")
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg(format!("--proto_path={}", proto_dir.display()))
        .args(PROTO_FILES)
        .output()
        .expect("failed to execute vendored protoc");
    assert!(
        output.status.success(),
        "protoc failed for the protoarc-schema fixtures:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    buffa_build::Config::new()
        .descriptor_set(&fds_path)
        .files(PROTO_FILES)
        .includes(&[proto_dir.as_path()])
        .include_file("mod.rs")
        .generate_views(false)
        .compile()
        .expect("buffa-build codegen failed for the protoarc-schema fixtures");
}
