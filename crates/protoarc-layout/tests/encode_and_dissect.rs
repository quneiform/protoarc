// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for `to_layout`, `patch_layout`, `patch_field` (including sub-byte `bit_unit`
//! read-modify-write and cross-page writes), `LayoutScheme::network_be()`, and `dissect_layers`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use buffa_descriptor::DescriptorPool;
use protoarc_layout::{
    LayoutScheme, dissect_layers, from_layout, patch_field, patch_layout, size_of, to_layout, view,
};
use protoarc_rule::{RedactionMode, verify_field_byte_range_proof};
use protoarc_tree::{FieldPath, FieldValue, NodeRef, ProtoNode, Scalar, Sha256Alg};
use protoarc_view::{InTree, Pages};

const PACKET_PROTO: &str = r#"syntax = "proto3";
package test.net;

import "protoarc/arcstar.proto";
import "protoarc/arcstar_dissect.proto";

message Eth {
  option (protoarc.arcstar.v0.protocol) = {
    abbrev: "eth"
    name: "Ethernet II"
    next: { field_path: [3] cases: [{ key: 0x0800, target: "test.net.Ip" }] }
  };
  repeated uint64 dst = 1 [
    (protoarc.arcstar.v0.facts) = { int: { bits: 8 } fixed_count: 6 },
    (protoarc.arcstar.v0.display) = { filter: "eth.dst", base: MAC }
  ];
  repeated uint64 src = 2 [
    (protoarc.arcstar.v0.facts) = { int: { bits: 8 } fixed_count: 6 },
    (protoarc.arcstar.v0.display) = { filter: "eth.src", base: MAC }
  ];
  uint64 ethertype = 3 [
    (protoarc.arcstar.v0.facts).int = { bits: 16 },
    (protoarc.arcstar.v0.display) = { filter: "eth.type", base: HEX }
  ];
}

message IpWord0 {
  option (protoarc.arcstar.v0.bit_unit) = 32;
  uint64 version = 1 [
    (protoarc.arcstar.v0.facts).int = { bits: 4 },
    (protoarc.arcstar.v0.display) = { filter: "ip.version", base: DEC }
  ];
  uint64 ihl = 2 [
    (protoarc.arcstar.v0.facts).int = { bits: 4 },
    (protoarc.arcstar.v0.display) = { filter: "ip.hdr_len", base: DEC }
  ];
  uint64 dscp = 3 [
    (protoarc.arcstar.v0.facts).int = { bits: 6 },
    (protoarc.arcstar.v0.display) = { filter: "ip.dscp", base: HEX }
  ];
  uint64 ecn = 4 [
    (protoarc.arcstar.v0.facts).int = { bits: 2 },
    (protoarc.arcstar.v0.display) = { filter: "ip.ecn", base: BIN }
  ];
  uint64 total_len = 5 [
    (protoarc.arcstar.v0.facts).int = { bits: 16 },
    (protoarc.arcstar.v0.display) = { filter: "ip.len", base: DEC }
  ];
}

message Ip {
  option (protoarc.arcstar.v0.protocol) = {
    abbrev: "ip"
    name: "IPv4"
    header_length: { field_path: [1, 2], scale: 4 }
    next: { field_path: [3] cases: [{ key: 80, target: "view:http/1.1" }] }
  };
  IpWord0 word0 = 1;
  uint64 ttl = 2 [
    (protoarc.arcstar.v0.facts).int = { bits: 8 },
    (protoarc.arcstar.v0.display) = { filter: "ip.ttl", base: DEC }
  ];
  uint64 proto_port = 3 [
    (protoarc.arcstar.v0.facts).int = { bits: 8 },
    (protoarc.arcstar.v0.display) = { filter: "ip.proto", base: DEC }
  ];
  sint64 delta = 4 [(protoarc.arcstar.v0.facts).int = { bits: 16 signed: true }];
  repeated uint64 src = 5 [
    (protoarc.arcstar.v0.facts) = { int: { bits: 8 } fixed_count: 4 },
    (protoarc.arcstar.v0.display) = { filter: "ip.src", base: IPV4 }
  ];
  uint64 pad_word = 6 [(protoarc.arcstar.v0.facts).int = { bits: 64 }];
}
"#;

fn compile(proto_src: &str, name: &str) -> DescriptorPool {
    let tmp = std::env::temp_dir().join(format!("protoarc_layout_t_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let proto_path = tmp.join(format!("{name}.proto"));
    let fds_path = tmp.join(format!("{name}.fds"));
    fs::write(&proto_path, proto_src).unwrap();

    let local_proto = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("proto");
    let proto_dir = if local_proto.join("protoarc/arcstar.proto").exists() {
        local_proto
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto")
    };
    let protoc = protoc_bin_vendored::protoc_bin_path().unwrap();
    let inc = protoc_bin_vendored::include_path().unwrap();
    let out = Command::new(protoc)
        .arg("--include_imports")
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg(format!("--proto_path={}", tmp.display()))
        .arg(format!("--proto_path={}", proto_dir.display()))
        .arg(format!("--proto_path={}", inc.display()))
        .arg(format!("{name}.proto"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = fs::read(&fds_path).unwrap();
    let _ = fs::remove_dir_all(&tmp);
    DescriptorPool::decode(&bytes).unwrap()
}

fn u64_val(v: u64) -> FieldValue {
    FieldValue::Scalar(Scalar::Uint64(v))
}

fn octets(bs: &[u8]) -> FieldValue {
    FieldValue::repeated(bs.iter().map(|&b| u64_val(u64::from(b))).collect())
}

#[test]
fn to_layout_and_patch_field_preserve_bit_fields_and_cross_page_boundaries() {
    let pool = compile(PACKET_PROTO, "enc_patch");
    let ip_desc = pool.message_by_name("test.net.Ip").unwrap();
    let net = LayoutScheme::network_be();
    // 4 (word0) + 1 (ttl) + 1 (proto_port) + 2 (delta) + 4 (src) + 8 (pad_word) = 20 B packed!
    assert_eq!(size_of(&net, &pool, ip_desc).unwrap(), 20);

    let word0 = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, u64_val(4)),
            (2, u64_val(5)),
            (3, u64_val(0x1a)),
            (4, u64_val(0b10)),
            (5, u64_val(120)),
        ]),
        Vec::new(),
    );
    let ip_node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Message(NodeRef::hot(word0))),
            (2, u64_val(64)),
            (3, u64_val(80)),
            (4, FieldValue::Scalar(Scalar::Int64(-1234))),
            (5, octets(&[10, 20, 30, 40])),
            (6, u64_val(0x0102_0304_0506_0708)),
        ]),
        Vec::new(),
    );

    // Cross-ABI round-trip: network_be (20 B) vs x86_64 (24 B due to 8-byte int64 alignment).
    let x86 = LayoutScheme::x86_64();
    let net_bytes = to_layout(&net, &pool, ip_desc, &ip_node).unwrap();
    let x86_bytes = to_layout(&x86, &pool, ip_desc, &ip_node).unwrap();
    assert_eq!(net_bytes.len(), 20);
    assert_eq!(x86_bytes.len(), 24);
    let d_net = from_layout(
        &net,
        &pool,
        ip_desc,
        net_bytes.as_slice(),
        0,
        RedactionMode::None,
    )
    .unwrap();
    let d_x86 = from_layout(
        &x86,
        &pool,
        ip_desc,
        x86_bytes.as_slice(),
        0,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(d_net.node.tree_hash(), d_x86.node.tree_hash());

    // Place the 20 B struct straddling the 4 KiB boundary between page 0 and page 1!
    let ram = Pages::build_empty_chunked(1, 4096, 256, 4).unwrap();
    let addr = 4090u64;
    let pages = Pages::new(&ram, 1, 4096, 4 * 4096);
    let ram = ram
        .fork_patch(&patch_layout(&net, &pool, ip_desc, &pages, addr, &ip_node).unwrap())
        .unwrap();

    // Mutate ONLY the 6-bit DSCP field inside the 32-bit bit_unit word0 via `patch_field`.
    let pages2 = Pages::new(&ram, 1, 4096, 4 * 4096);
    let dscp_patch = patch_field(
        &net,
        &pool,
        ip_desc,
        &pages2,
        addr,
        &FieldPath::fields(&[1, 3]),
        &u64_val(0x2e),
    )
    .unwrap();
    let ram2 = ram.fork_patch(&dscp_patch).unwrap();

    let pages3 = Pages::new(&ram2, 1, 4096, 4 * 4096);
    let decoded = view(&net, &pool, ip_desc, &pages3, addr)
        .unwrap()
        .outcome
        .unwrap();
    let FieldValue::Message(NodeRef::Hot(w0)) = decoded.node.get_field(1).unwrap() else {
        panic!("expected word0");
    };
    // DSCP updated to 0x2e while every sibling bit-field and cross-page field stayed intact!
    assert_eq!(w0.get_field(1), Some(&u64_val(4)));
    assert_eq!(w0.get_field(2), Some(&u64_val(5)));
    assert_eq!(w0.get_field(3), Some(&u64_val(0x2e)));
    assert_eq!(w0.get_field(4), Some(&u64_val(0b10)));
    assert_eq!(w0.get_field(5), Some(&u64_val(120)));
    assert_eq!(
        decoded.node.get_field(4),
        Some(&FieldValue::Scalar(Scalar::Int64(-1234)))
    );
    assert_eq!(
        decoded.node.get_field(6),
        Some(&u64_val(0x0102_0304_0506_0708))
    );
}

#[test]
fn dissect_layers_chains_eth_ip_http_json_and_patches_by_filter() {
    let pool = compile(PACKET_PROTO, "dissect_chain");
    let eth_desc = pool.message_by_name("test.net.Eth").unwrap();
    let ip_desc = pool.message_by_name("test.net.Ip").unwrap();
    let net = LayoutScheme::network_be();

    let eth_bytes = to_layout(
        &net,
        &pool,
        eth_desc,
        &ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, octets(&[1, 2, 3, 4, 5, 6])),
                (2, octets(&[6, 5, 4, 3, 2, 1])),
                (3, u64_val(0x0800)),
            ]),
            Vec::new(),
        ),
    )
    .unwrap();
    let ip_bytes = to_layout(
        &net,
        &pool,
        ip_desc,
        &ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (
                    1,
                    FieldValue::Message(NodeRef::hot(ProtoNode::new(
                        RedactionMode::None,
                        BTreeMap::from([(1, u64_val(4)), (2, u64_val(5)), (5, u64_val(200))]),
                        Vec::new(),
                    ))),
                ),
                (2, u64_val(64)),
                (3, u64_val(80)),
                (5, octets(&[192, 168, 1, 9])),
            ]),
            Vec::new(),
        ),
    )
    .unwrap();
    let body = r#"{"amount":99}"#;
    let http = format!(
        "POST /pay HTTP/1.1\r\nHost: x.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut raw = Vec::new();
    raw.extend_from_slice(&eth_bytes);
    raw.extend_from_slice(&ip_bytes);
    raw.extend_from_slice(http.as_bytes());

    let arc = InTree::build_chunked(1, 32, raw).unwrap();
    let wire = InTree::new(&arc, &FieldPath::fields(&[1]))
        .unwrap()
        .unwrap();
    let pkt = dissect_layers(&net, &pool, eth_desc, &wire, 0).unwrap();

    assert_eq!(pkt.field("eth.src").unwrap().formatted, "06:05:04:03:02:01");
    assert_eq!(pkt.field("ip.src").unwrap().formatted, "192.168.1.9");
    assert_eq!(pkt.field("http.request.method").unwrap().formatted, "POST");
    assert_eq!(pkt.field("json.amount").unwrap().formatted, "99");

    // Mutate ip.ttl by Wireshark filter name.
    let patch = pkt
        .patch_field_by_filter(&net, &pool, &wire, "ip.ttl", &u64_val(31))
        .unwrap();
    let arc2 = arc.fork_patch(&patch).unwrap();
    let wire2 = InTree::new(&arc2, &FieldPath::fields(&[1]))
        .unwrap()
        .unwrap();
    let pkt2 = dissect_layers(&net, &pool, eth_desc, &wire2, 0).unwrap();
    assert_eq!(pkt2.field("ip.ttl").unwrap().formatted, "31");

    // Verify no-std proof on json.amount directly against arc2's root.
    let sha = Sha256Alg::new();
    let root = arc2.root_hash(&sha).unwrap();
    let proofs = pkt2
        .field("json.amount")
        .unwrap()
        .carrier
        .prove_in(&arc2, &sha)
        .unwrap();
    assert_eq!(proofs.len(), 1);
    assert!(verify_field_byte_range_proof(
        root,
        &proofs[0],
        arc2.root().chunk_config(),
        RedactionMode::None,
    ));
}

const ARC_SHORT_PROTO: &str = r#"syntax = "proto3";
package test.short;

import "protoarc/arc.proto";

message PaddedRecord {
  option (arc.msg_align) = 16;
  uint32 tag      = 1 [(arc.bits) = 16, (arc.pad_after) = 2];
  uint32 pid      = 2;
  sint32 delta    = 3 [(arc.pad_before) = 4];
  uint64 seq      = 4 [(arc.align) = 8];
}
"#;

#[test]
fn short_arc_options_native_32_64_scalars_and_padding_policy() {
    let pool = compile(ARC_SHORT_PROTO, "arc_short_pad");
    let desc = pool.message_by_name("test.short.PaddedRecord").unwrap();
    let strict = LayoutScheme::x86_64();
    let live = LayoutScheme::x86_64().ignore_padding();

    // Layout:
    //   tag   (u16) at +0..+2, pad_after 2 -> end 4
    //   pid   (u32) at +4..+8
    //   pad_before 4 -> end 12; delta (i32) at +12..+16
    //   seq   (u64, align 8) at +16..+24
    //   msg_align 16 -> total size 32 B (8 B tail padding at +24..+32)
    assert_eq!(size_of(&strict, &pool, desc).unwrap(), 32);

    let node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Scalar(Scalar::Uint32(0xCAFE))),
            (2, FieldValue::Scalar(Scalar::Uint32(42))),
            (3, FieldValue::Scalar(Scalar::Int32(-77))),
            (4, FieldValue::Scalar(Scalar::Uint64(9_000_000_001))),
        ]),
        Vec::new(),
    );
    let mut raw = to_layout(&strict, &pool, desc, &node).unwrap();
    assert_eq!(raw.len(), 32);

    // Strict mode accepts zero-padded bytes and decodes exact native Scalar::Uint32/Int32/Uint64.
    let decoded =
        from_layout(&strict, &pool, desc, raw.as_slice(), 0, RedactionMode::None).unwrap();
    assert_eq!(decoded.node.tree_hash(), node.tree_hash());
    assert_eq!(
        decoded.node.get_field(1),
        Some(&FieldValue::Scalar(Scalar::Uint32(0xCAFE)))
    );
    assert_eq!(
        decoded.node.get_field(3),
        Some(&FieldValue::Scalar(Scalar::Int32(-77)))
    );

    // Dirty the explicit pad_after (2..4), pad_before (8..12), and tail alignment padding (24..32).
    raw[2..4].fill(0xDE);
    raw[8..12].fill(0xAD);
    raw[24..32].fill(0xBE);

    // Strict mode refuses dirty padding; `.ignore_padding()` never even reads padding bytes!
    assert!(from_layout(&strict, &pool, desc, raw.as_slice(), 0, RedactionMode::None).is_err());

    struct ForbidPaddingReads<'a>(&'a [u8]);
    impl protoarc_arcstar::ByteSource for ForbidPaddingReads<'_> {
        fn read(
            &self,
            at: u64,
            len: usize,
        ) -> Result<std::borrow::Cow<'_, [u8]>, protoarc_arcstar::Refusal> {
            let end = at + len as u64;
            for pad in [2u64..4, 8..12, 24..32] {
                assert!(
                    end <= pad.start || at >= pad.end,
                    "ignore_padding must never read padding range {pad:?} (read {at}..{end})"
                );
            }
            Ok(std::borrow::Cow::Borrowed(
                &self.0[at as usize..end as usize],
            ))
        }
    }
    let decoded_live = from_layout(
        &live,
        &pool,
        desc,
        &ForbidPaddingReads(&raw),
        0,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(decoded_live.node.tree_hash(), node.tree_hash());
}
