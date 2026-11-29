use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
    let proto_dir = manifest_dir.join("proto");
    let proto_file = "bench/v1/snapshot.proto";

    println!("cargo:rerun-if-changed=build.rs");
    println!(
        "cargo:rerun-if-changed={}",
        proto_dir.join(proto_file).display()
    );

    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    let fds_path = out_dir.join("bench_snapshot.fds");

    let output = Command::new(&protoc)
        .arg("--include_imports")
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg(format!("--proto_path={}", proto_dir.display()))
        .arg(proto_file)
        .output()
        .expect("failed to execute vendored protoc");
    assert!(
        output.status.success(),
        "protoc failed for protoarc-bench:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    buffa_build::Config::new()
        .descriptor_set(&fds_path)
        .files(&[proto_file])
        .includes(&[proto_dir.as_path()])
        .include_file("buffa_gen.rs")
        .preserve_unknown_fields(true)
        .use_bytes_type()
        .compile()
        .expect("buffa-build codegen failed for protoarc-bench");

    protoarc_build::Config::new()
        .descriptor_set(&fds_path)
        .packages(&["bench.v1"])
        .module_root("crate::buffa_gen")
        .out_file(out_dir.join("protoarc_bench_gen.rs"))
        .compile()
        .expect("protoarc-build codegen failed for protoarc-bench");
}
