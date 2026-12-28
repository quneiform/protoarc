# Standard ArcStar Descriptors (stdarc)

Reusable, RFC-aligned ArcStar `.proto` schemas bundled by protoarc-stdarc (`protoarc::stdarc` behind the `stdarc` feature). Network, C FFI, and X.509 schemas use proto3; canonical JSON-in-Proto uses edition 2023.

## Packages

- `stdarc/net/` — Wire-level network protocol headers with Wireshark-style `(arc.ws)` filters and `(arc.proto)` next-layer dispatch chains:
  - `ethernet.proto`: Ethernet II (`stdarc.net.EthernetHeader`) and 802.1Q VLAN tag (`stdarc.net.VlanTag`)
  - `arp.proto`: RFC 826 ARP (`stdarc.net.ArpPacket`)
  - `ipv4.proto`: RFC 791 IPv4 (`stdarc.net.Ipv4Header`)
  - `ipv6.proto`: RFC 8200 IPv6 (`stdarc.net.Ipv6Header`)
  - `icmp.proto`: RFC 792 ICMP (`stdarc.net.IcmpHeader`) and RFC 4443 ICMPv6 (`stdarc.net.Icmpv6Header`)
  - `tcp.proto`: RFC 9293 TCP (`stdarc.net.TcpHeader`, dispatches HTTP/1.1 views on ports 80 and 8080 and TLS on ports 443 and 8443)
  - `tls.proto`: RFC 8446 and RFC 6520 TLS record, handshake, and heartbeat headers (`TlsRecordHeader`, `TlsHandshakeHeader`, `TlsHeartbeatHeader`)
  - `udp.proto`: RFC 768 UDP (`stdarc.net.UdpHeader`, dispatches DNS on port 53)
  - `dns.proto`: RFC 1035 DNS fixed header (`stdarc.net.DnsHeader`)
- `stdarc/cffi/` — Standard POSIX, ELF64, and kernel C ABI struct layouts (`Timespec`, `Timeval`, `SockaddrIn`, `Elf64Ident`, `Elf64Ehdr`, `ProcessControlBlock`).
- `stdarc/x509/` — ASN.1 DER X.509 certificate schemas (`Certificate`, `TbsCertificate`, `AlgorithmIdentifier`, `Name`, `Validity`, `Extension`).
- `stdarc/json/` — Canonical schemaless JSON-in-Proto (`stdarc.json.Value`, `Array`, `Object`).

## Quick Usage

```rust
use protoarc::view::InTree;
use protoarc::{FieldPath, stdarc};

// Dissect raw network frames stored in a ProtoArc bytes leaf:
let arc = InTree::build_bytes(1, frame_bytes);
let src = InTree::new(&arc, &FieldPath::fields(&[1]))?.expect("bytes leaf");
let packet = stdarc::dissect_ethernet(&src)?;

// Decode a C ABI struct slice or an X.509 DER certificate into a canonical ProtoNode:
let ts = stdarc::decode_layout(
    stdarc::cffi::TIMESPEC,
    &stdarc::lp64_le_scheme(),
    raw_bytes.as_slice(),
)?;
let cert = stdarc::decode_x509(&der_bytes)?;
```
