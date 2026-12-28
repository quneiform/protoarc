# ArcStar Foreign-Struct Sharing Examples

Four runnable examples showing how ProtoArc and ArcStar commit, structurally share, patch, and selectively prove non-protobuf binary formats using custom external `.proto` schemas compiled at build time via `protoarc_codegen::Build` (`examples/arcstar/build.rs`). For ready-to-use bundled network, POSIX/ELF64 C FFI, X.509 DER, and canonical JSON-in-Proto schemas, see [stdarc/README.md](../../stdarc/README.md); for the normative specification, see [docs/arcstar-spec.md](../../docs/arcstar-spec.md).

## Examples

| Example | Binary format | What it demonstrates |
|---|---|---|
| `c_struct_cross_abi_sharing` | C structures across LP64 and ILP32 BE ABIs | Decoding two different ABI memory layouts (with `ignore_padding`) into one canonical ProtoArc tree hash, lifting into a generated `NodeStateMerkle` wrapper, forking 256 snapshots via `edit_sub_metrics`, and proving a nested metric field. |
| `x509_fleet_sharing` | ASN.1 DER X.509 certificates | Decoding a fleet of certificates via `DerScheme::from_defaults`, sharing identical issuer and algorithm subtrees across commits, renewing a certificate via typed `ServiceCertMerkle::edit_sub_tbs`, round-tripping byte-identical DER via `to_der`, and proving `tbs.serial` without exposing sibling fields. |
| `paged_guest_ram_cow` | 4 KiB paged guest memory (`map<uint64, bytes>`) | Reading and patching (`patch_field`) a C `ProcessControlBlock` embedded inside a 64-page Radix-16 guest RAM map, keeping 63 of 64 untouched pages pointer-shared across forks while proving the PCB inside a 256 B chunk that excludes a same-page TLS secret. |
| `wireshark_http_packet` | Captured Ethernet II / IPv4 / TCP / HTTP / JSON frame | Layered Wireshark-style packet dissection via `dissect_layers`, patching header fields by filter name (`PacketDissection::patch_field_by_filter`), and proving a nested JSON body field while keeping HTTP authorization headers disjoint. |

## Running the Examples

```bash
cargo run -p protoarc-arcstar-examples --example c_struct_cross_abi_sharing
cargo run -p protoarc-arcstar-examples --example x509_fleet_sharing
cargo run -p protoarc-arcstar-examples --example paged_guest_ram_cow
cargo run -p protoarc-arcstar-examples --example wireshark_http_packet
```
