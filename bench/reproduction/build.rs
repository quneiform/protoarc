use std::path::PathBuf;

fn main() {
    let protoc = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc");
    unsafe {
        std::env::set_var("PROTOC", &protoc);
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let proto_dir = manifest_dir.join("proto");
    let fhir_proto = proto_dir.join("fhir_record.proto");
    let chain_proto = proto_dir.join("chain_state.proto");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    println!("cargo:rerun-if-changed={}", fhir_proto.display());
    println!("cargo:rerun-if-changed={}", chain_proto.display());

    for (proto_file, fds_name) in [
        (&fhir_proto, "fhir_record.fds"),
        (&chain_proto, "chain_state.fds"),
    ] {
        let fds_path = out_dir.join(fds_name);
        let status = std::process::Command::new(&protoc)
            .arg("-I")
            .arg(&proto_dir)
            .arg("--include_imports")
            .arg("--descriptor_set_out")
            .arg(&fds_path)
            .arg(proto_file)
            .status()
            .expect("invoke protoc");
        assert!(status.success(), "protoc failed for {fds_name}");
    }

    let buffa_out = out_dir.join("buffa_gen");
    std::fs::create_dir_all(&buffa_out).unwrap();
    buffa_build::Config::new()
        .files(&[&fhir_proto, &chain_proto])
        .includes(&[&proto_dir])
        .out_dir(&buffa_out)
        .generate_views(true)
        .compile()
        .expect("buffa-build compile");

    let prost_out = out_dir.join("prost_gen");
    std::fs::create_dir_all(&prost_out).unwrap();
    prost_build::Config::new()
        .out_dir(&prost_out)
        .compile_protos(&[&fhir_proto, &chain_proto], &[&proto_dir])
        .expect("prost-build compile");
}
