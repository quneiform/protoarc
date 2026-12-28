# protoarc-stdarc

Compiled descriptors and ready-to-use schemes for the bundled standard ArcStar library (`protoarc::stdarc` behind the `stdarc` feature).

## Included Packages

- `stdarc.net`: Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, TLS (record, handshake, heartbeat), UDP, and DNS headers with Wireshark-style filters and next-layer dispatch (`dissect_ethernet`, `dissect_ipv4`, `dissect_ipv6`, `dissect_tls`, `dissect_from`).
- `stdarc.cffi`: POSIX, ELF64, and kernel C ABI structs (`Timespec`, `Timeval`, `SockaddrIn`, `Elf64Ident`, `Elf64Ehdr`, `ProcessControlBlock`) via `decode_layout` and preconfigured ABI schemes (`lp64_le_scheme`, `ilp32_be_scheme`, `packed_le_scheme`, `network_scheme`).
- `stdarc.x509`: ASN.1 DER X.509 certificate schemas (`Certificate`, `TbsCertificate`, `AlgorithmIdentifier`, `Name`, `Validity`, `Extension`) via `x509_der_scheme`, `decode_x509`, and `encode_x509`.
- `stdarc.json`: Canonical schemaless JSON-in-Proto (`stdarc.json.Value`, `Array`, `Object`).

See [stdarc/README.md](../../stdarc/README.md) and the [ArcStar Specification](../../docs/arcstar-spec.md).
