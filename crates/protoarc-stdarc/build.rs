// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

fn main() {
    protoarc_codegen::Build::new()
        .includes(["proto"])
        .protos([
            "stdarc/net/ethernet.proto",
            "stdarc/net/arp.proto",
            "stdarc/net/ipv4.proto",
            "stdarc/net/ipv6.proto",
            "stdarc/net/icmp.proto",
            "stdarc/net/tcp.proto",
            "stdarc/net/tls.proto",
            "stdarc/net/udp.proto",
            "stdarc/net/dns.proto",
            "stdarc/cffi/cffi.proto",
            "stdarc/x509/x509.proto",
            "stdarc/json/json.proto",
        ])
        .descriptor_set_name("stdarc.fds")
        .include_source_info(true)
        .compile_descriptor_set()
        .expect("compile stdarc descriptors");
}
