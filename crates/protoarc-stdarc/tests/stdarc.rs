// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use protoarc_layout::{size_of, to_layout};
use protoarc_stdarc::{
    cffi, decode_layout, decode_x509, descriptor_pool, dissect_ethernet, encode_x509,
    ilp32_be_scheme, lp64_le_scheme, network_scheme, packed_le_scheme,
};
use protoarc_tree::{
    Bytes as BufBytes, FieldPath, FieldValue, NodeRef, ProtoArc, ProtoNode, RedactionMode, Scalar,
};
use protoarc_view::InTree;

fn build_eth_ipv4_tcp_http_json() -> Vec<u8> {
    let body = br#"{"account":"acct-42","amount":12500,"currency":"USD"}"#;
    let http = format!(
        "POST /v1/transfers HTTP/1.1\r\nHost: ledger.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut app = http.into_bytes();
    app.extend_from_slice(body);

    let mut frame = Vec::new();
    // Ethernet II (14 B): dst, src, ethertype=0x0800
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    // IPv4 (20 B): ver=4, ihl=5, proto=6 (TCP), ttl=64, 10.0.0.1 -> 10.0.0.2
    let total_len = (20 + 20 + app.len()) as u16;
    frame.push((4 << 4) | 5);
    frame.push(0x00);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&0x1234u16.to_be_bytes());
    frame.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    frame.push(64); // TTL
    frame.push(6); // TCP
    frame.extend_from_slice(&0x0000u16.to_be_bytes());
    frame.extend_from_slice(&[10, 0, 0, 1]);
    frame.extend_from_slice(&[10, 0, 0, 2]);

    // TCP (20 B): src=51515, dst=8080, data_offset=5, flags=PSH|ACK (0x018)
    frame.extend_from_slice(&51515u16.to_be_bytes());
    frame.extend_from_slice(&8080u16.to_be_bytes());
    frame.extend_from_slice(&1000u32.to_be_bytes());
    frame.extend_from_slice(&2000u32.to_be_bytes());
    let word3: u32 = (5u32 << 28) | (0x018u32 << 16) | 65535u32;
    frame.extend_from_slice(&word3.to_be_bytes());
    frame.extend_from_slice(&0x0000u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());

    frame.extend_from_slice(&app);
    frame
}

#[test]
fn dissect_ethernet_ipv4_tcp_http_json_and_patch() {
    let raw = build_eth_ipv4_tcp_http_json();
    let packet_arc = InTree::build_chunked(1, 64, raw).unwrap();
    let source = InTree::new(&packet_arc, &FieldPath::fields(&[1]))
        .unwrap()
        .unwrap();

    let d = dissect_ethernet(&source).expect("dissect ethernet/ipv4/tcp/http/json");
    let abbrevs: Vec<&str> = d.layers.iter().map(|l| l.abbrev.as_str()).collect();
    assert_eq!(abbrevs, vec!["eth", "ip", "tcp", "http", "json"]);

    assert_eq!(d.field("eth.dst").unwrap().formatted, "aa:bb:cc:dd:ee:ff");
    assert_eq!(d.field("ip.src").unwrap().formatted, "10.0.0.1");
    assert_eq!(d.field("ip.dst").unwrap().formatted, "10.0.0.2");
    assert_eq!(d.field("ip.ttl").unwrap().formatted, "64");
    assert_eq!(d.field("tcp.dstport").unwrap().formatted, "8080");
    assert_eq!(d.field("http.request.method").unwrap().formatted, "POST");
    assert_eq!(d.field("json.amount").unwrap().formatted, "12500");

    // Patch ip.ttl from 64 -> 63 directly in the captured packet via PatchTree.
    let pool = descriptor_pool();
    let scheme = network_scheme();
    let patch = d
        .patch_field_by_filter(
            &scheme,
            &pool,
            &source,
            "ip.ttl",
            &FieldValue::Scalar(Scalar::Uint32(63)),
        )
        .expect("patch ip.ttl");
    let patched_arc = packet_arc.fork_patch(&patch).expect("apply patch");
    let patched_src = InTree::new(&patched_arc, &FieldPath::fields(&[1]))
        .unwrap()
        .unwrap();
    let d2 = dissect_ethernet(&patched_src).expect("re-dissect patched packet");
    assert_eq!(d2.field("ip.ttl").unwrap().formatted, "63");
    assert_eq!(d2.field("json.amount").unwrap().formatted, "12500");
}

#[test]
fn dissect_vlan_ipv4_udp_dns() {
    let mut frame = Vec::new();
    // Ethernet II -> 802.1Q VLAN (0x8100)
    frame.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&0x8100u16.to_be_bytes());
    // VLAN tag (4 B): pcp=3, dei=0, vid=100, inner ethertype=0x0800
    let tci: u16 = (3 << 13) | 100;
    frame.extend_from_slice(&tci.to_be_bytes());
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 (20 B): proto=17 (UDP)
    let total_len: u16 = 20 + 8 + 12;
    frame.push((4 << 4) | 5);
    frame.push(0);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&0x0001u16.to_be_bytes());
    frame.extend_from_slice(&0x0000u16.to_be_bytes());
    frame.push(128);
    frame.push(17); // UDP
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&[192, 168, 1, 10]);
    frame.extend_from_slice(&[8, 8, 8, 8]);
    // UDP (8 B): src=53000, dst=53 (DNS)
    frame.extend_from_slice(&53000u16.to_be_bytes());
    frame.extend_from_slice(&53u16.to_be_bytes());
    frame.extend_from_slice(&20u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    // DNS header (12 B): id=0xbeef, rd=1 (0x0100), qdcount=1
    frame.extend_from_slice(&0xbeefu16.to_be_bytes());
    frame.extend_from_slice(&0x0100u16.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());

    let packet_arc = InTree::build_chunked(1, 64, frame).unwrap();
    let wire = InTree::new(&packet_arc, &FieldPath::fields(&[1]))
        .unwrap()
        .unwrap();
    let d = dissect_ethernet(&wire).expect("dissect vlan/ipv4/udp/dns");
    let abbrevs: Vec<&str> = d.layers.iter().map(|l| l.abbrev.as_str()).collect();
    assert_eq!(abbrevs, vec!["eth", "vlan", "ip", "udp", "dns"]);
    assert_eq!(d.field("vlan.id").unwrap().formatted, "100");
    assert_eq!(d.field("udp.dstport").unwrap().formatted, "53");
    assert_eq!(d.field("dns.id").unwrap().formatted, "0xbeef");
    assert_eq!(d.field("dns.flags.recdesired").unwrap().formatted, "1");
    assert_eq!(d.field("dns.count.queries").unwrap().formatted, "1");
}

#[test]
fn dissect_ethernet_arp_and_ipv6_icmpv6() {
    // 1. Ethernet -> ARP
    let mut arp = Vec::new();
    arp.extend_from_slice(&[0xff; 6]);
    arp.extend_from_slice(&[0x02, 0x42, 0xac, 0x11, 0x00, 0x02]);
    arp.extend_from_slice(&0x0806u16.to_be_bytes());
    arp.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    arp.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    arp.push(6);
    arp.push(4);
    arp.extend_from_slice(&1u16.to_be_bytes()); // Request
    arp.extend_from_slice(&[0x02, 0x42, 0xac, 0x11, 0x00, 0x02]);
    arp.extend_from_slice(&[172, 17, 0, 2]);
    arp.extend_from_slice(&[0; 6]);
    arp.extend_from_slice(&[172, 17, 0, 1]);

    let arp_arc = InTree::build_chunked(1, 64, arp).unwrap();
    let arp_wire = InTree::new(&arp_arc, &FieldPath::fields(&[1]))
        .unwrap()
        .unwrap();
    let d_arp = dissect_ethernet(&arp_wire).expect("dissect arp");
    assert_eq!(
        d_arp
            .layers
            .iter()
            .map(|l| l.abbrev.as_str())
            .collect::<Vec<_>>(),
        vec!["eth", "arp"]
    );
    assert_eq!(
        d_arp.field("arp.src.proto_ipv4").unwrap().formatted,
        "172.17.0.2"
    );
    assert_eq!(
        d_arp.field("arp.dst.proto_ipv4").unwrap().formatted,
        "172.17.0.1"
    );

    // 2. Ethernet -> IPv6 -> ICMPv6
    let mut v6 = Vec::new();
    v6.extend_from_slice(&[0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);
    v6.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    v6.extend_from_slice(&0x86DDu16.to_be_bytes());
    let word0: u32 = (6u32 << 28) | 0x12345u32;
    v6.extend_from_slice(&word0.to_be_bytes());
    v6.extend_from_slice(&8u16.to_be_bytes()); // payload_len
    v6.push(58); // ICMPv6
    v6.push(255); // hop_limit
    // src: 2001:db8::1
    v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    // dst: ff02::1
    v6.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    // ICMPv6 Echo Request (type=128, code=0)
    v6.extend_from_slice(&[128, 0, 0xab, 0xcd, 0x00, 0x01, 0x00, 0x02]);

    let v6_arc = InTree::build_chunked(1, 64, v6).unwrap();
    let v6_wire = InTree::new(&v6_arc, &FieldPath::fields(&[1]))
        .unwrap()
        .unwrap();
    let d_v6 = dissect_ethernet(&v6_wire).expect("dissect ipv6/icmpv6");
    assert_eq!(
        d_v6.layers
            .iter()
            .map(|l| l.abbrev.as_str())
            .collect::<Vec<_>>(),
        vec!["eth", "ipv6", "icmpv6"]
    );
    assert_eq!(d_v6.field("ipv6.src").unwrap().formatted, "2001:db8::1");
    assert_eq!(d_v6.field("ipv6.dst").unwrap().formatted, "ff02::1");
    assert_eq!(d_v6.field("icmpv6.type").unwrap().formatted, "128");
}

#[test]
fn cffi_cross_abi_timespec_and_elf64_share_canonical_root() {
    let pool = descriptor_pool();
    let ts_desc = pool.message_by_name(cffi::TIMESPEC).unwrap();

    // Canonical Timespec { tv_sec = 1_700_000_000, tv_nsec = 500_000_000 }
    let node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Scalar(Scalar::Int64(1_700_000_000))),
            (2, FieldValue::Scalar(Scalar::Int64(500_000_000))),
        ]),
        Vec::new(),
    );

    let lp64 = lp64_le_scheme();
    let ilp32_be = ilp32_be_scheme();
    assert_eq!(size_of(&lp64, &pool, ts_desc).unwrap(), 16);
    assert_eq!(size_of(&ilp32_be, &pool, ts_desc).unwrap(), 8);

    let lp64_bytes = to_layout(&lp64, &pool, ts_desc, &node).unwrap();
    let be32_bytes = to_layout(&ilp32_be, &pool, ts_desc, &node).unwrap();
    assert_ne!(lp64_bytes, be32_bytes);

    let lp64_dec = decode_layout(cffi::TIMESPEC, &lp64, lp64_bytes.as_slice()).unwrap();
    let be32_dec = decode_layout(cffi::TIMESPEC, &ilp32_be, be32_bytes.as_slice()).unwrap();
    assert_eq!(
        ProtoArc::from_node(Arc::new(lp64_dec)).tree_hash(),
        ProtoArc::from_node(Arc::new(be32_dec)).tree_hash()
    );

    // Check ELF64 header size == 64 bytes under LP64 and packed LE.
    let elf_desc = pool.message_by_name(cffi::ELF64_EHDR).unwrap();
    assert_eq!(size_of(&lp64, &pool, elf_desc).unwrap(), 64);
    assert_eq!(size_of(&packed_le_scheme(), &pool, elf_desc).unwrap(), 64);
    let _ = BufBytes::new();
}

#[test]
fn x509_der_round_trip() {
    let alg = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(
            1,
            FieldValue::Bytes(BufBytes::from_static(&[42, 134, 72, 206, 61, 4, 3, 2])),
        )]),
        Vec::new(),
    );
    let name = |cn: &str| {
        ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::String(Arc::from("US"))),
                (2, FieldValue::String(Arc::from("ProtoArc"))),
                (3, FieldValue::String(Arc::from(cn))),
            ]),
            Vec::new(),
        )
    };
    let validity = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (
                1,
                FieldValue::Bytes(BufBytes::from_static(b"260101000000Z")),
            ),
            (
                2,
                FieldValue::Bytes(BufBytes::from_static(b"270101000000Z")),
            ),
        ]),
        Vec::new(),
    );
    let ext = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Bytes(BufBytes::from_static(&[85, 29, 32]))),
            (2, FieldValue::Scalar(Scalar::Bool(true))),
            (3, FieldValue::String(Arc::from("stdarc-policy"))),
        ]),
        Vec::new(),
    );
    let tbs = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (
                1,
                FieldValue::Bytes(BufBytes::from_static(&[0x01, 0x02, 0x03])),
            ),
            (2, FieldValue::Message(NodeRef::Hot(Arc::new(alg.clone())))),
            (
                3,
                FieldValue::Message(NodeRef::Hot(Arc::new(name("Root CA")))),
            ),
            (4, FieldValue::Message(NodeRef::Hot(Arc::new(validity)))),
            (
                5,
                FieldValue::Message(NodeRef::Hot(Arc::new(name("svc.internal")))),
            ),
            (
                6,
                FieldValue::Bytes(BufBytes::from_static(&[0x00, 0x04, 0xaa, 0xbb, 0xcc])),
            ),
            (7, FieldValue::Message(NodeRef::Hot(Arc::new(ext)))),
        ]),
        Vec::new(),
    );
    let cert = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Message(NodeRef::Hot(Arc::new(tbs)))),
            (2, FieldValue::Message(NodeRef::Hot(Arc::new(alg)))),
            (
                3,
                FieldValue::Bytes(BufBytes::from_static(&[0x00, 0xde, 0xad, 0xbe, 0xef])),
            ),
        ]),
        Vec::new(),
    );

    let der = encode_x509(&cert).expect("encode stdarc.x509.Certificate");
    let decoded = decode_x509(&der).expect("decode stdarc.x509.Certificate");
    let der2 = encode_x509(&decoded).expect("re-encode stdarc.x509.Certificate");
    assert_eq!(der, der2);
    assert_eq!(
        ProtoArc::from_node(Arc::new(cert)).tree_hash(),
        ProtoArc::from_node(Arc::new(decoded)).tree_hash()
    );
}

#[test]
fn bundled_stdarc_protos_match_workspace_root() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root_stdarc = manifest_dir.join("../../stdarc");
    if !root_stdarc.exists() {
        return;
    }
    for rel in [
        "net/ethernet.proto",
        "net/arp.proto",
        "net/ipv4.proto",
        "net/ipv6.proto",
        "net/icmp.proto",
        "net/tcp.proto",
        "net/tls.proto",
        "net/udp.proto",
        "net/dns.proto",
        "cffi/cffi.proto",
        "x509/x509.proto",
        "json/json.proto",
    ] {
        let a = std::fs::read(manifest_dir.join("proto/stdarc").join(rel)).unwrap();
        let b = std::fs::read(root_stdarc.join(rel)).unwrap();
        assert_eq!(
            a, b,
            "stdarc/{rel} out of sync with crates/protoarc-stdarc/proto/stdarc/{rel}"
        );
    }
}

#[test]
fn stdarc_json_value_matches_canonical_protobuf_wire() {
    use protoarc_wire::{CanonicalScheme, from_json_value_crep, from_wire, to_wire_with_scheme};

    let pool = descriptor_pool();
    let val_desc = pool
        .message_by_name(protoarc_stdarc::json::VALUE)
        .expect("stdarc.json.Value descriptor");

    let j1 = br#"{"z": -0.0, "b": 1.00, "a": "\u0068i", "arr": [1e0, true, null, []], "obj": {}}"#;
    let j2 = br#"{"obj":{},"arr":[1,true,null,[]],"a":"hi","b":1,"z":0}"#;

    let arc1 = from_json_value_crep(j1, RedactionMode::None).unwrap();
    let arc2 = from_json_value_crep(j2, RedactionMode::None).unwrap();
    assert_eq!(arc1.tree_hash(), arc2.tree_hash());

    // Serializing `CrepKind::JsonValue` under `stdarc.json.Value` with `CanonicalScheme`
    // produces identical canonical Protobuf wire bytes for all equivalent JSON inputs!
    let w1 = to_wire_with_scheme(&CanonicalScheme, &pool, val_desc, &arc1).unwrap();
    let w2 = to_wire_with_scheme(&CanonicalScheme, &pool, val_desc, &arc2).unwrap();
    assert_eq!(w1, w2);

    let decoded = from_wire(&pool, val_desc, &w1, RedactionMode::None).unwrap();
    assert_eq!(decoded.tree_hash(), arc1.tree_hash());

    // Self-recursive `stdarc.json.Value` -> `Object`/`Array` -> `Value` JSON Schema must use
    // Draft 2020-12 root `"$ref": "#"` with zero dangling `$defs` references.
    let schema = protoarc_wire::json_schema::message_to_json_schema(
        &pool,
        val_desc,
        &protoarc_wire::json_schema::JsonSchemaOptions::new(),
    )
    .unwrap();
    let defs = schema.get("$defs").and_then(|v| v.as_object()).unwrap();
    let arr_items = defs["stdarc.json.Array"]
        .get("properties")
        .unwrap()
        .get("elements")
        .unwrap();
    assert_eq!(
        arr_items
            .get("items")
            .and_then(|i| i.get("$ref"))
            .and_then(|v| v.as_str()),
        Some("#")
    );
}

#[test]
fn dissect_ethernet_ipv4_tcp_tls_handshake_and_heartbeat_overread() {
    let build_eth_ipv4_tcp = |dst_port: u16, app: &[u8]| -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame.extend_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let total_len = (20 + 20 + app.len()) as u16;
        frame.push((4 << 4) | 5);
        frame.push(0);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&0x2222u16.to_be_bytes());
        frame.extend_from_slice(&0x4000u16.to_be_bytes());
        frame.push(64);
        frame.push(6); // TCP
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&[10, 0, 0, 16]);
        frame.extend_from_slice(&[10, 0, 0, 2]);
        frame.extend_from_slice(&54321u16.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        let word3: u32 = (5u32 << 28) | (0x018u32 << 16) | 65535u32;
        frame.extend_from_slice(&word3.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(app);
        frame
    };

    // 1. TLS ClientHello on port 443: record content_type=22 (0x16), version=0x0301, length=4,
    //    handshake msg_type=1 (ClientHello), length=0.
    let tls_hello = [0x16u8, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00];
    let hello_arc = InTree::build_chunked(1, 64, build_eth_ipv4_tcp(443, &tls_hello)).unwrap();
    let hello_wire = InTree::new(&hello_arc, &FieldPath::fields(&[1]))
        .unwrap()
        .unwrap();
    let d_hello = dissect_ethernet(&hello_wire).expect("dissect tls clienthello");
    assert_eq!(
        d_hello
            .layers
            .iter()
            .map(|l| l.abbrev.as_str())
            .collect::<Vec<_>>(),
        vec!["eth", "ip", "tcp", "tls", "tls.handshake"]
    );
    assert_eq!(
        d_hello.field("tls.record.content_type").unwrap().formatted,
        "22"
    );
    assert_eq!(
        d_hello.field("tls.record.version").unwrap().formatted,
        "0x0301"
    );
    assert_eq!(d_hello.field("tls.handshake.type").unwrap().formatted, "1");

    // 2. RFC 6520 TLS Heartbeat over-read on port 8443 (CVE-2014-0160 pattern):
    //    record content_type=24 (0x18), version=0x0302, record_length=3,
    //    heartbeat type=1 (Request), claimed payload_length=16384 (0x4000) -> 16384 + 3 > 3!
    let tls_hb = [0x18u8, 0x03, 0x02, 0x00, 0x03, 0x01, 0x40, 0x00];
    let hb_arc = InTree::build_chunked(1, 64, build_eth_ipv4_tcp(8443, &tls_hb)).unwrap();
    let hb_wire = InTree::new(&hb_arc, &FieldPath::fields(&[1]))
        .unwrap()
        .unwrap();
    let d_hb = dissect_ethernet(&hb_wire).expect("dissect tls heartbeat");
    assert_eq!(
        d_hb.layers
            .iter()
            .map(|l| l.abbrev.as_str())
            .collect::<Vec<_>>(),
        vec!["eth", "ip", "tcp", "tls", "tls.heartbeat"]
    );
    let rec_len: u32 = d_hb
        .field("tls.record.length")
        .unwrap()
        .formatted
        .parse()
        .unwrap();
    let hb_len: u32 = d_hb
        .field("tls.heartbeat.payload_length")
        .unwrap()
        .formatted
        .parse()
        .unwrap();
    assert_eq!(rec_len, 3);
    assert_eq!(hb_len, 16384);
    assert!(
        hb_len + 3 > rec_len,
        "Heartbleed over-read detected directly from ArcStar header"
    );
}
