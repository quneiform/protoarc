# ProtoArc Layered Architecture & Zero-Serde Codecs

ProtoArc is organized as a layered, content-addressed data plane so applications can adopt only the layer they need without pulling in heavy runtime or serialization dependencies:

1. **Core (`protoarc-rule`, `protoarc-tree`, `protoarc-wire`, `protoarc-cel`, `protoarc-build`):**
   Immutable copy-on-write protobuf field trees (`ProtoArc`), deterministic Merkle hashing (`TreeHash`), cold slab storage (`BlockStore`, `mmap`), selective projection/redaction (`Mask`, `RedactionMode`), Merkle proofs, and `#![no_std]` non-stub projected views.
2. **Codecs & Schema Adapters (`protoarc-codec`, and future database/columnar adapters):**
   Zero-`serde` streaming ingestion and emission between text/document formats (JSON, with YAML/TOML and SQL/Arrow adapters planned on the same model) and `ProtoArc`, plus schema adapters that compile JSON Schema / OpenAPI definitions into protobuf descriptors and `.proto` source files.
3. **Connections & Multi-RPC Transports (next layer):**
   Thin protocol bridges (framed protobuf, gRPC, JSON-RPC 2.0, HTTP/REST) layered over `protoarc-codec` + `FragmentCache` so one immutable `ProtoArc` tree can be served simultaneously across binary and text protocols with minimal allocation.
4. **Cross-Language Manipulation & Slab Allocator Interface (`protoarc-c`):**
   A single C-ABI manipulation surface (`pa_slab_alloc` + `pa_slab_commit`) that lets any language (Zig `std.mem.Allocator`, Swift, Go, Python, Node/C++) allocate and format payloads directly into a writable slab and hand them to `commit()`, which enforces canonicalization (c14n) against the configured `ProtoArcProfile` (`ChunkTreeConfig`, `RedactionMode`, hash algorithm set) and seals the slab read-only with zero copy across FFI.

---

## Why `protoarc-codec` Exists

### 1. Zero-`serde` Streaming & Zero-Copy String Sharing
Conventional JSON-to-protobuf pipelines deserialize into a heap-allocated `serde_json::Value` DOM (`HashMap<String, Value>`), copy every key and string into owned `String`s, convert to a `DynamicMessage`, and serialize again.

`protoarc-codec` eliminates the DOM layer entirely:
- **`JsonScanner`** scans validated UTF-8 `&[u8]` directly, borrowing unescaped strings as `Cow::Borrowed(&str)` and writing straight into `ProtoNode` / `FieldValue` (`Arc<str>`, `Bytes`, `BTreeMap`).
- **`SharedUtf8(Bytes)`** provides `O(1)` atomic-refcount UTF-8 slicing over transport buffers and `ProtoArc` slabs.
- **`FragmentCache` (`(TreeHash, CodecId) -> Bytes`)** leverages `ProtoArc`'s content-addressed `TreeHash`: when N concurrent readers (for example, multiple JSON-RPC or REST clients) read the same immutable subtree, it is encoded to UTF-8 JSON `Bytes` **once** and fanned out via `Bytes::clone()` — sharing the exact same backing memory pointer (`a.as_ptr() == b.as_ptr()`).

### 2. Two Ingestion Modes: Strongly-Typed and Dynamic
Real systems deal with both strongly-typed domain messages and untyped external payloads:
- **Typed mode (`json_to_protoarc` / `protoarc_to_json`):** Guided by a `buffa_descriptor::MessageDescriptor` (and `DescriptorPool`). Gives full protobuf field numbers, scalar/enum validation, nested messages, maps, repeated fields, and wire-compatible `ProtoArc::to_wire_with_scheme` output.
- **Dynamic mode (`json_to_dynamic_protoarc` / `dynamic_protoarc_to_json`):** Ingests arbitrary schemaless JSON into canonical `google.protobuf.Value` / `Struct` / `ListValue` field numbers. Because `ProtoNode` stores map entries in a sorted `BTreeMap`, semantically identical JSON objects with different key orders hash to the **exact same `TreeHash`**.

### 3. JSON Schema → `FileDescriptorProto` + `.proto` Emission
Modern tool and agent ecosystems (such as **MCP** `inputSchema`, **ACP** session messages, and OpenAPI/REST specs) publish JSON Schemas rather than `.proto` files.
- `json_schema_to_file_descriptor` deterministically compiles a JSON Schema (sorted property order for stable field numbers, `$defs`/`$ref`, enums, arrays, nested objects, and `additionalProperties` maps) into a `FileDescriptorProto` and `DescriptorPool`.
- `file_descriptor_to_proto_text` emits clean, deterministic `syntax = "proto3";` `.proto` source files for downstream codegen pipelines, `protoc`, or human review.
- Checked-in examples for **MCP** (`crates/protoarc-codec/fixtures/mcp_v1.proto`) and **ACP** (`crates/protoarc-codec/fixtures/acp_v1.proto`) are verified byte-for-byte in `crates/protoarc-codec/tests/mcp_acp_adapter_and_bench.rs`.
