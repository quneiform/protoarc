// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standard ArcStar descriptor library (`protoarc-stdarc`).
//!
//! Bundles compiled Protobuf descriptors and ready-to-use schemes for common wire, C ABI,
//! ASN.1 DER, and JSON-in-Proto formats:
//! - Network protocol headers (`stdarc.net`): Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6, ICMP,
//!   ICMPv6, TCP, TLS (record, handshake, heartbeat), UDP, and DNS with Wireshark-style display
//!   filters and next-layer dispatch.
//! - C FFI / ABI structs (`stdarc.cffi`): `Timespec`, `Timeval`, `SockaddrIn`, `Elf64Ident`,
//!   `Elf64Ehdr`, and `ProcessControlBlock`.
//! - X.509 DER structures (`stdarc.x509`): `Certificate`, `TbsCertificate`,
//!   `AlgorithmIdentifier`, `Name`, `Validity`, and `Extension`.
//! - Canonical JSON-in-Proto (`stdarc.json`): `Value`, `Array`, and `Object`.

#![forbid(unsafe_code)]

use std::sync::{Arc, OnceLock};

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use protoarc_arcstar::{ByteSource, DerField, DerForm};
use protoarc_der::{DerError, DerScheme, from_der, to_der};
use protoarc_layout::{LayoutError, LayoutScheme, PacketDissection, dissect_layers, from_layout};
use protoarc_tree::{ProtoNode, RedactionMode};
use protoarc_view::Bytes;

/// Raw compiled `FileDescriptorSet` bytes containing every `stdarc.*` descriptor.
pub const STDARC_FDS_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/stdarc.fds"));

/// Well-known message full names in `stdarc.net`.
pub mod net {
    pub const ETHERNET_HEADER: &str = "stdarc.net.EthernetHeader";
    pub const VLAN_TAG: &str = "stdarc.net.VlanTag";
    pub const ARP_PACKET: &str = "stdarc.net.ArpPacket";
    pub const IPV4_HEADER: &str = "stdarc.net.Ipv4Header";
    pub const IPV6_HEADER: &str = "stdarc.net.Ipv6Header";
    pub const ICMP_HEADER: &str = "stdarc.net.IcmpHeader";
    pub const ICMPV6_HEADER: &str = "stdarc.net.Icmpv6Header";
    pub const TCP_HEADER: &str = "stdarc.net.TcpHeader";
    pub const TLS_RECORD_HEADER: &str = "stdarc.net.TlsRecordHeader";
    pub const TLS_HANDSHAKE_HEADER: &str = "stdarc.net.TlsHandshakeHeader";
    pub const TLS_HEARTBEAT_HEADER: &str = "stdarc.net.TlsHeartbeatHeader";
    pub const UDP_HEADER: &str = "stdarc.net.UdpHeader";
    pub const DNS_HEADER: &str = "stdarc.net.DnsHeader";
}

/// Well-known message full names in `stdarc.cffi`.
pub mod cffi {
    pub const TIMESPEC: &str = "stdarc.cffi.Timespec";
    pub const TIMEVAL: &str = "stdarc.cffi.Timeval";
    pub const SOCKADDR_IN: &str = "stdarc.cffi.SockaddrIn";
    pub const ELF64_IDENT: &str = "stdarc.cffi.Elf64Ident";
    pub const ELF64_EHDR: &str = "stdarc.cffi.Elf64Ehdr";
    pub const PROCESS_CONTROL_BLOCK: &str = "stdarc.cffi.ProcessControlBlock";
}

/// Well-known message full names in `stdarc.x509`.
pub mod x509 {
    pub const ALGORITHM_IDENTIFIER: &str = "stdarc.x509.AlgorithmIdentifier";
    pub const NAME: &str = "stdarc.x509.Name";
    pub const VALIDITY: &str = "stdarc.x509.Validity";
    pub const EXTENSION: &str = "stdarc.x509.Extension";
    pub const TBS_CERTIFICATE: &str = "stdarc.x509.TbsCertificate";
    pub const CERTIFICATE: &str = "stdarc.x509.Certificate";
}

/// Well-known message full names in `stdarc.json`.
pub mod json {
    pub const VALUE: &str = "stdarc.json.Value";
    pub const ARRAY: &str = "stdarc.json.Array";
    pub const OBJECT: &str = "stdarc.json.Object";
}

fn shared_pool() -> &'static Arc<DescriptorPool> {
    static POOL: OnceLock<Arc<DescriptorPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        Arc::new(DescriptorPool::decode(STDARC_FDS_BYTES).expect("bundled stdarc.fds must decode"))
    })
}

/// Return the shared, cached [`DescriptorPool`] containing all `stdarc.*` descriptors.
pub fn descriptor_pool() -> Arc<DescriptorPool> {
    Arc::clone(shared_pool())
}

/// Look up a `stdarc` message descriptor by full name (e.g. `net::ETHERNET_HEADER`).
pub fn message(full_name: &str) -> Result<&'static MessageDescriptor, LayoutError> {
    shared_pool()
        .as_ref()
        .message_by_name(full_name)
        .ok_or_else(|| LayoutError::Lowering(format!("unknown stdarc message '{full_name}'")))
}

/// Packed network byte order layout scheme (`LayoutScheme::network_be()`).
pub fn network_scheme() -> LayoutScheme {
    LayoutScheme::network_be()
}

/// Standard LP64 / x86_64 SysV C ABI layout scheme (`LayoutScheme::x86_64()`).
pub fn lp64_le_scheme() -> LayoutScheme {
    LayoutScheme::x86_64()
}

/// Standard 32-bit big-endian C ABI layout scheme (`LayoutScheme::be32()`).
pub fn ilp32_be_scheme() -> LayoutScheme {
    LayoutScheme::be32()
}

/// Packed little-endian layout scheme (`LayoutScheme::packed_le()`).
pub fn packed_le_scheme() -> LayoutScheme {
    LayoutScheme::packed_le()
}

/// Dissect a raw Ethernet II frame through VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS,
/// HTTP/1.1, and JSON layers using the bundled `stdarc.net` schemas.
pub fn dissect_ethernet(bytes: &dyn Bytes) -> Result<PacketDissection, LayoutError> {
    dissect_from(net::ETHERNET_HEADER, bytes)
}

/// Dissect a raw IPv4 packet starting at the IPv4 header.
pub fn dissect_ipv4(bytes: &dyn Bytes) -> Result<PacketDissection, LayoutError> {
    dissect_from(net::IPV4_HEADER, bytes)
}

/// Dissect a raw IPv6 packet starting at the IPv6 header.
pub fn dissect_ipv6(bytes: &dyn Bytes) -> Result<PacketDissection, LayoutError> {
    dissect_from(net::IPV6_HEADER, bytes)
}

/// Dissect a raw TLS record (dispatching into `TlsHandshakeHeader` or `TlsHeartbeatHeader`).
pub fn dissect_tls(bytes: &dyn Bytes) -> Result<PacketDissection, LayoutError> {
    dissect_from(net::TLS_RECORD_HEADER, bytes)
}

/// Dissect raw network bytes starting from any `stdarc.net.*` header message name.
pub fn dissect_from(
    root_message: &str,
    bytes: &dyn Bytes,
) -> Result<PacketDissection, LayoutError> {
    let pool = descriptor_pool();
    let desc = pool
        .message_by_name(root_message)
        .ok_or_else(|| LayoutError::Lowering(format!("unknown stdarc message '{root_message}'")))?;
    let scheme = network_scheme();
    dissect_layers(&scheme, &pool, desc, bytes, 0)
}

/// Decode a `stdarc.cffi.*` (or any `stdarc.*`) layout-backed struct from `bytes` under `scheme`.
pub fn decode_layout(
    message_name: &str,
    scheme: &LayoutScheme,
    bytes: &(impl ByteSource + ?Sized),
) -> Result<ProtoNode, LayoutError> {
    let pool = descriptor_pool();
    let desc = pool
        .message_by_name(message_name)
        .ok_or_else(|| LayoutError::Lowering(format!("unknown stdarc message '{message_name}'")))?;
    let decoded = from_layout(scheme, &pool, desc, bytes, 0, RedactionMode::None)?;
    Ok(decoded.node)
}

fn cached_x509_der_scheme() -> Result<&'static DerScheme, DerError> {
    static SCHEME: OnceLock<Result<DerScheme, String>> = OnceLock::new();
    let res = SCHEME.get_or_init(|| {
        let pool = shared_pool();
        let desc = pool
            .message_by_name(x509::CERTIFICATE)
            .ok_or_else(|| "missing stdarc.x509.Certificate".to_owned())?;
        DerScheme::from_defaults(
            pool,
            desc,
            [
                DerField {
                    message: x509::NAME.into(),
                    number: 1,
                    form: DerForm::PRINTABLE_STRING.into(),
                    ..Default::default()
                },
                DerField {
                    message: x509::TBS_CERTIFICATE.into(),
                    number: 1,
                    form: DerForm::INTEGER.into(),
                    ..Default::default()
                },
            ],
        )
        .map_err(|e| e.to_string())
    });
    res.as_ref().map_err(|msg| DerError::Lowering(msg.clone()))
}

/// Ready-made [`DerScheme`] for [`x509::CERTIFICATE`] (printable country string, arbitrary-length
/// integer serial, BIT STRING public key and signature).
pub fn x509_der_scheme() -> Result<DerScheme, DerError> {
    cached_x509_der_scheme().cloned()
}

/// Decode a DER-encoded [`x509::CERTIFICATE`] into a canonical [`ProtoNode`].
pub fn decode_x509(der_bytes: &[u8]) -> Result<ProtoNode, DerError> {
    let pool = shared_pool();
    let desc = pool
        .message_by_name(x509::CERTIFICATE)
        .ok_or_else(|| DerError::Lowering("missing stdarc.x509.Certificate".into()))?;
    let scheme = cached_x509_der_scheme()?;
    let decoded = from_der(scheme, pool, desc, der_bytes, RedactionMode::None)?;
    Ok(decoded.node)
}

/// Re-encode a [`x509::CERTIFICATE`] [`ProtoNode`] back to canonical DER bytes.
pub fn encode_x509(node: &ProtoNode) -> Result<Vec<u8>, DerError> {
    let pool = shared_pool();
    let desc = pool
        .message_by_name(x509::CERTIFICATE)
        .ok_or_else(|| DerError::Lowering("missing stdarc.x509.Certificate".into()))?;
    let scheme = cached_x509_der_scheme()?;
    to_der(scheme, pool, desc, node)
}
