//! End-to-end tests and micro-benchmark demonstrating `protoarc-codec` across:
//! 1. Real MCP (`ToolCall` / `ToolResult`) JSON Schema -> `FileDescriptorProto` -> `.proto` emission
//!    (verified byte-for-byte against `fixtures/mcp_v1.proto`) -> typed `JSON <-> ProtoArc` + wire round-trip.
//! 2. Real ACP (`PromptTurn` / `SessionUpdate`) JSON Schema -> `FileDescriptorProto` -> `.proto` emission
//!    (verified byte-for-byte against `fixtures/acp_v1.proto`) -> typed `JSON <-> ProtoArc`.
//! 3. Schemaless / dynamic `JSON <-> ProtoArc` (`google.protobuf.Value`/`Struct`) with key-order-independent `TreeHash`.
//! 4. `FragmentCache` zero-copy multi-reader fan-out proof (`a.as_ptr() == b.as_ptr()`) and timing comparison.

use std::time::Instant;

use bytes::Bytes;
use protoarc_codec::{
    FragmentCache, SharedUtf8, dynamic_protoarc_to_json, dynamic_protoarc_to_json_cached,
    file_descriptor_to_proto_text, json_schema_to_descriptor_pool, json_schema_to_file_descriptor,
    json_to_dynamic_protoarc, json_to_protoarc, protoarc_to_json, protoarc_to_json_cached,
};
use protoarc_tree::{RedactionMode, Sha256Alg};
use protoarc_wire::{ExactScheme, ProtoArcWireExt};

const MCP_TOOL_RESULT_SCHEMA: &[u8] = br##"{
  "$defs": {
    "ContentBlock": {
      "type": "object",
      "properties": {
        "kind": { "enum": ["text", "image", "resource"] },
        "mimeType": { "type": "string" },
        "text": { "type": "string" },
        "blob": { "type": "string", "contentEncoding": "base64" }
      }
    }
  },
  "type": "object",
  "properties": {
    "callId": { "type": "string" },
    "toolName": { "type": "string" },
    "isError": { "type": "boolean" },
    "durationMs": { "type": "integer" },
    "content": {
      "type": "array",
      "items": { "$ref": "#/$defs/ContentBlock" }
    },
    "meta": {
      "type": "object",
      "additionalProperties": { "type": "string" }
    }
  }
}"##;

const ACP_SESSION_UPDATE_SCHEMA: &[u8] = br##"{
  "$defs": {
    "ToolEvent": {
      "type": "object",
      "properties": {
        "callId": { "type": "string" },
        "name": { "type": "string" },
        "status": { "enum": ["pending", "running", "completed", "failed"] },
        "output": { "type": "string" }
      }
    }
  },
  "type": "object",
  "properties": {
    "sessionId": { "type": "string" },
    "turnSeq": { "type": "integer" },
    "agent": { "type": "string" },
    "phase": { "enum": ["planning", "executing", "reviewing", "done"] },
    "summary": { "type": "string" },
    "toolEvents": {
      "type": "array",
      "items": { "$ref": "#/$defs/ToolEvent" }
    },
    "labels": {
      "type": "object",
      "additionalProperties": { "type": "string" }
    }
  }
}"##;

#[test]
fn mcp_json_schema_emits_proto_and_roundtrips_typed_protoarc() {
    let fd = json_schema_to_file_descriptor("mcp.v1", "ToolResult", MCP_TOOL_RESULT_SCHEMA)
        .expect("compile MCP JSON Schema");
    let emitted = file_descriptor_to_proto_text(&fd);
    let expected = include_str!("../fixtures/mcp_v1.proto");
    assert_eq!(
        emitted, expected,
        "emitted mcp_v1.proto drifted from checked-in fixture:\n{emitted}"
    );

    let pool = json_schema_to_descriptor_pool("mcp.v1", "ToolResult", MCP_TOOL_RESULT_SCHEMA)
        .expect("build DescriptorPool");
    let desc = pool
        .message_by_name("mcp.v1.ToolResult")
        .expect("mcp.v1.ToolResult message");

    let payload = br#"{
      "callId": "call-01",
      "toolName": "read_file",
      "isError": false,
      "durationMs": 42,
      "content": [
        { "kind": "KIND_TEXT", "mimeType": "text/plain", "text": "hello \"protoarc\"\nline2" },
        { "kind": "KIND_IMAGE", "mimeType": "image/png", "blob": "AQIDBA==" }
      ],
      "meta": { "host": "local", "trace": "abc-123" }
    }"#;

    let arc =
        json_to_protoarc(&pool, desc, payload, RedactionMode::None).expect("JSON -> ProtoArc");
    let json_out = protoarc_to_json(&arc, &pool, desc).expect("ProtoArc -> JSON");

    // Re-ingest the emitted JSON and confirm identical TreeHash!
    let arc2 = json_to_protoarc(&pool, desc, &json_out, RedactionMode::None)
        .expect("re-parse emitted JSON");
    assert_eq!(
        arc.root_hash(&Sha256Alg::default()).unwrap(),
        arc2.root_hash(&Sha256Alg::default()).unwrap()
    );

    // Also verify wire round-trip through protoarc-wire ExactScheme!
    let wire = arc
        .to_wire_with_scheme(&ExactScheme, &pool, desc)
        .expect("ProtoArc -> protobuf wire");
    let arc_from_wire = protoarc_tree::ProtoArc::from_wire(&pool, desc, &wire, RedactionMode::None)
        .expect("protobuf wire -> ProtoArc");
    assert_eq!(
        arc.root_hash(&Sha256Alg::default()).unwrap(),
        arc_from_wire.root_hash(&Sha256Alg::default()).unwrap()
    );
}

#[test]
fn acp_json_schema_emits_proto_and_roundtrips_typed_protoarc() {
    let fd = json_schema_to_file_descriptor("acp.v1", "SessionUpdate", ACP_SESSION_UPDATE_SCHEMA)
        .expect("compile ACP JSON Schema");
    let emitted = file_descriptor_to_proto_text(&fd);
    let expected = include_str!("../fixtures/acp_v1.proto");
    assert_eq!(
        emitted, expected,
        "emitted acp_v1.proto drifted from checked-in fixture:\n{emitted}"
    );

    let pool = json_schema_to_descriptor_pool("acp.v1", "SessionUpdate", ACP_SESSION_UPDATE_SCHEMA)
        .expect("build DescriptorPool");
    let desc = pool
        .message_by_name("acp.v1.SessionUpdate")
        .expect("acp.v1.SessionUpdate message");

    let payload = br#"{
      "sessionId": "sess-99",
      "turnSeq": 7,
      "agent": "codex",
      "phase": "PHASE_REVIEWING",
      "summary": "Reviewed diff across 4 files",
      "toolEvents": [
        { "callId": "tc-1", "name": "grep", "status": "STATUS_COMPLETED", "output": "3 matches" }
      ],
      "labels": { "lane": "ux", "priority": "p0" }
    }"#;

    let arc =
        json_to_protoarc(&pool, desc, payload, RedactionMode::None).expect("JSON -> ProtoArc");
    let json_out = protoarc_to_json(&arc, &pool, desc).expect("ProtoArc -> JSON");
    let arc2 = json_to_protoarc(&pool, desc, &json_out, RedactionMode::None)
        .expect("re-parse emitted JSON");
    assert_eq!(
        arc.root_hash(&Sha256Alg::default()).unwrap(),
        arc2.root_hash(&Sha256Alg::default()).unwrap()
    );
}

#[test]
fn dynamic_json_protoarc_is_key_order_independent_and_roundtrips() {
    let a = br#"{"z": [1, true, null, "hi"], "a": {"k2": "v2", "k1": "v1"}}"#;
    let b = br#"{"a": {"k1": "v1", "k2": "v2"}, "z": [1, true, null, "hi"]}"#;

    let arc_a = json_to_dynamic_protoarc(a, RedactionMode::None).expect("parse dynamic a");
    let arc_b = json_to_dynamic_protoarc(b, RedactionMode::None).expect("parse dynamic b");
    assert_eq!(
        arc_a.root_hash(&Sha256Alg::default()).unwrap(),
        arc_b.root_hash(&Sha256Alg::default()).unwrap(),
        "dynamic ProtoArc TreeHash must be canonical regardless of JSON key order"
    );

    let out = dynamic_protoarc_to_json(&arc_a).expect("emit dynamic JSON");
    let arc_c = json_to_dynamic_protoarc(&out, RedactionMode::None).expect("re-parse dynamic JSON");
    assert_eq!(
        arc_a.root_hash(&Sha256Alg::default()).unwrap(),
        arc_c.root_hash(&Sha256Alg::default()).unwrap()
    );

    let cache = FragmentCache::new(16);
    let hit1 = dynamic_protoarc_to_json_cached(&arc_a, &cache).expect("cache miss -> fill");
    let hit2 = dynamic_protoarc_to_json_cached(&arc_b, &cache).expect("cache hit");
    assert_eq!(hit1.as_ptr(), hit2.as_ptr(), "must share backing buffer");
}

#[test]
fn fragment_cache_zero_copy_multi_reader_fanout_and_shared_utf8() {
    // 1. Verify SharedUtf8 zero-copy sub-slicing shares the exact same buffer pointer.
    let backing = Bytes::from_static(b"prefix:shared-payload:suffix");
    let full = SharedUtf8::from_utf8_bytes(backing).expect("valid utf8");
    let slice = full.slice(7..21);
    assert_eq!(slice.as_str(), "shared-payload");
    assert_eq!(
        slice.as_bytes().as_ptr(),
        unsafe_free_ptr_offset(full.as_bytes(), 7)
    );

    // 2. Build a 256 KiB MCP ToolResult ProtoArc and fan out to 100 RPC readers via FragmentCache.
    let pool = json_schema_to_descriptor_pool("mcp.v1", "ToolResult", MCP_TOOL_RESULT_SCHEMA)
        .expect("pool");
    let desc = pool.message_by_name("mcp.v1.ToolResult").expect("desc");

    let big_text = "x".repeat(256 * 1024);
    let payload = format!(
        r#"{{"callId":"fanout-1","toolName":"diff","isError":false,"durationMs":3,"content":[{{"kind":"KIND_TEXT","mimeType":"text/plain","text":"{big_text}"}}]}}"#
    );
    let arc = json_to_protoarc(&pool, desc, payload.as_bytes(), RedactionMode::None)
        .expect("256 KiB JSON -> ProtoArc");

    let cache = FragmentCache::new(64);
    let t0 = Instant::now();
    let first = protoarc_to_json_cached(&arc, &pool, desc, &cache).expect("first encode");
    let first_us = t0.elapsed().as_micros();

    let t1 = Instant::now();
    for _ in 0..100 {
        let next = protoarc_to_json_cached(&arc, &pool, desc, &cache).expect("cached fan-out");
        assert_eq!(
            first.as_ptr(),
            next.as_ptr(),
            "cached multi-reader fan-out must return identical Bytes pointer"
        );
        assert_eq!(first.len(), next.len());
    }
    let fanout_100_us = t1.elapsed().as_micros();
    assert_eq!(cache.len(), 1);
    eprintln!(
        "protoarc-codec 256 KiB MCP ToolResult: first encode = {first_us} us, 100x zero-copy fan-out = {fanout_100_us} us"
    );
}

fn unsafe_free_ptr_offset(slice: &[u8], offset: usize) -> *const u8 {
    slice[offset..].as_ptr()
}
