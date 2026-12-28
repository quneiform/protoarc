// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::process::Command;
use std::sync::Arc;

use buffa_descriptor::DescriptorPool;
use bytes::Bytes;
use protoarc_tree::{
    BlockReader, ColdRef, CrepId, CrepKind, EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue,
    HasherAlg, JsonRepParams, MapKey, MemProvider, MrepId, NodeRef, PathStep, ProjectionMask,
    ProtoNode, ProtoTree, PublishedManifest, ReclaimOptions, RedactionMode, RepArena, RepDemand,
    RepError, RepId, RootedTree, Scalar, Sha256Alg, SnapshotId, SnapshotRepIndex, SnapshotView,
    StorageProvider, StoreError, Stub, StubKind, SyncMode, TreeHash, VerifyMode,
};
use protoarc_wire::json::{
    JsonDecodeOptions, JsonEncodeOptions, JsonError, JsonReuseMode, JsonScheme,
    canonicalize_json_number, from_json, from_json_multirep, from_json_value_crep,
    from_json_value_multirep, json_crep_field, json_crep_number_path, json_crep_object_path,
    parse_json_value, schema_fingerprint, to_json, to_json_multirep, to_json_value_crep,
    to_json_value_multirep, to_json_with_options,
};
use protoarc_wire::json_schema::{
    JsonSchemaOptions, SourceComments, message_to_json_schema_with_comments,
    message_to_json_schema_with_fds,
};
use protoarc_wire::{CanonicalScheme, EncodingScheme, from_wire, to_wire_with_scheme};

const TEST_PROTO: &str = r#"
edition = "2023";
package test.jsonrep;

import "google/protobuf/any.proto";
import "google/protobuf/duration.proto";
import "google/protobuf/empty.proto";
import "google/protobuf/field_mask.proto";
import "google/protobuf/struct.proto";
import "google/protobuf/timestamp.proto";
import "google/protobuf/wrappers.proto";

// Operational status of a ledger item.
enum Status {
  // Unspecified default status.
  STATUS_UNSPECIFIED = 0;
  // Item is active.
  STATUS_ACTIVE = 1;
  // Item is archived.
  STATUS_ARCHIVED = 2;
}

// Nested item stored in arrays, maps, and singular fields.
message Item {
  // Unique item title.
  string title = 1;
  // Signed 64-bit balance in minor units.
  int64 balance = 2;
  // Arbitrary binary payload (base64 in JSON).
  bytes payload = 3;
  Status status = 4;
}

// Distinct nested message types sharing field number #1 (regression test for per-subtree CrepKind).
message AlphaPayload {
  string alpha_name = 1;
}

message BetaPayload {
  string beta_label = 1;
}

message DualPayloadEnvelope {
  AlphaPayload alpha = 1;
  BetaPayload beta = 2;
}

// Well-known types showcase message.
message WktEnvelope {
  google.protobuf.Timestamp created_at = 1;
  google.protobuf.Duration timeout = 2;
  google.protobuf.Empty empty = 3;
  google.protobuf.FieldMask update_mask = 4;
  google.protobuf.Int64Value opt_count = 5;
  google.protobuf.StringValue opt_note = 6;
  google.protobuf.BoolValue opt_flag = 7;
  google.protobuf.BytesValue opt_blob = 8;
  google.protobuf.Any detail = 9;
  google.protobuf.Any wkt_detail = 10;
}

// Top-level document exercising scalars, oneofs, maps, repeated messages, and dynamic JSON.
message Document {
  string doc_id = 1;
  uint64 revision = 2;
  bool verified = 3;
  double score = 4;
  Item primary = 5;
  repeated Item items = 6;
  map<string, Item> by_key = 7;
  map<int64, string> labels = 8;

  oneof source {
    string url = 9;
    bytes inline_blob = 10;
  }

  google.protobuf.Struct metadata = 11;
  // Recursive link to test cycle-safe JSON Schema generation.
  Document parent = 12;
  float ratio = 13;
  int32 count32 = 14;
  uint32 ucount32 = 15;
}

// Service exercising RPC and method source comment extraction.
service LedgerService {
  // Fetch a document snapshot.
  rpc GetDocument(Document) returns (Document);
}
"#;

fn compile_test_fds() -> &'static (Vec<u8>, DescriptorPool) {
    static COMPILED: std::sync::OnceLock<(Vec<u8>, DescriptorPool)> = std::sync::OnceLock::new();
    COMPILED.get_or_init(|| {
        let tmp = std::env::temp_dir().join(format!(
            "protoarc_json_multirep_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let proto_path = tmp.join("doc.proto");
        let fds_path = tmp.join("doc.fds");
        std::fs::write(&proto_path, TEST_PROTO).unwrap();

        let protoc = protoc_bin_vendored::protoc_bin_path().unwrap();
        let inc = protoc_bin_vendored::include_path().unwrap();
        let out = Command::new(protoc)
            .arg("--include_imports")
            .arg("--include_source_info")
            .arg(format!("--proto_path={}", tmp.display()))
            .arg(format!("--proto_path={}", inc.display()))
            .arg(format!("--descriptor_set_out={}", fds_path.display()))
            .arg("doc.proto")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "protoc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let fds = std::fs::read(&fds_path).unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
        let pool = DescriptorPool::decode(&fds).unwrap();
        (fds, pool)
    })
}

#[test]
fn protojson_matches_protobuf_wire_canonical_tree_hash() {
    let (_, pool) = compile_test_fds();
    let desc = pool.message_by_name("test.jsonrep.Document").unwrap();

    // Two visually distinct JSON spellings (different key order, whitespace, snake_case vs camelCase,
    // int64 as string vs integer, enum by name vs number, unpadded vs padded base64).
    let json_pretty = br#"{
      "verified": true,
      "doc_id": "doc-\uD83D\uDE80-1",
      "revision": "9007199254740993",
      "score": 42.5,
      "url": "https://protoarc.dev",
      "primary": {
        "status": "STATUS_ACTIVE",
        "payload": "AQIDBA==",
        "balance": "-1234567890123",
        "title": "Primary"
      },
      "items": [
        { "title": "A", "balance": "10", "status": 2 }
      ],
      "by_key": {
        "k1": { "title": "Mapped", "balance": 99, "payload": "AQIDBA" }
      },
      "labels": {
        "-7": "neg",
        "42": "answer"
      },
      "metadata": {
        "env": "prod",
        "retries": 3,
        "tags": ["fast", true, null]
      }
    }"#;

    let json_compact = r#"{"docId":"doc-🚀-1","revision":9007199254740993,"verified":true,"score":42.5,"primary":{"title":"Primary","balance":"-1234567890123","payload":"AQIDBA==","status":"STATUS_ACTIVE"},"items":[{"title":"A","balance":10,"status":"STATUS_ARCHIVED"}],"byKey":{"k1":{"title":"Mapped","balance":"99","payload":"AQIDBA=="}},"labels":{"-7":"neg","42":"answer"},"url":"https://protoarc.dev","metadata":{"env":"prod","retries":3,"tags":["fast",true,null]}}"#.as_bytes();

    let arc_a = from_json(pool, desc, json_pretty, RedactionMode::None).unwrap();
    let arc_b = from_json(pool, desc, json_compact, RedactionMode::None).unwrap();
    assert_eq!(arc_a.tree_hash(), arc_b.tree_hash());

    // Round-trip through CanonicalScheme Protobuf wire bytes -> exact same TreeHash!
    let wire_bytes = to_wire_with_scheme(&CanonicalScheme, pool, desc, &arc_a).unwrap();
    let arc_wire = from_wire(pool, desc, &wire_bytes, RedactionMode::None).unwrap();
    assert_eq!(arc_a.tree_hash(), arc_wire.tree_hash());

    // Canonical JsonScheme check + re-decode parity.
    let scheme = JsonScheme::new();
    let canonical_json = scheme.encode_node(pool, desc, arc_a.root()).unwrap();
    scheme.check(pool, desc, &canonical_json).unwrap();
    assert!(scheme.check(pool, desc, json_pretty).is_err());

    let arc_c = from_json(pool, desc, &canonical_json, RedactionMode::None).unwrap();
    assert_eq!(arc_a.tree_hash(), arc_c.tree_hash());
}

#[test]
fn strict_json_refusals_and_oneof_exclusivity() {
    let (_, pool) = compile_test_fds();
    let desc = pool.message_by_name("test.jsonrep.Document").unwrap();

    // Duplicate object key
    assert!(matches!(
        from_json(
            pool,
            desc,
            br#"{"docId":"a","docId":"b"}"#,
            RedactionMode::None
        ),
        Err(JsonError::DuplicateKey { .. })
    ));

    // Trailing comma
    assert!(matches!(
        from_json(pool, desc, br#"{"docId":"a",}"#, RedactionMode::None),
        Err(JsonError::Syntax { .. })
    ));

    // Leading zero on number
    assert!(matches!(
        from_json(pool, desc, br#"{"revision":01}"#, RedactionMode::None),
        Err(JsonError::Syntax { .. })
    ));

    // Real oneof conflict (`url` and `inlineBlob` both set)
    assert!(matches!(
        from_json(
            pool,
            desc,
            br#"{"url":"https://x","inlineBlob":"AQID"}"#,
            RedactionMode::None
        ),
        Err(JsonError::OneofConflict { .. })
    ));

    // Unknown field refused by default, accepted with ignore_unknown_fields(true)
    let with_unknown = br#"{"docId":"ok","mysteryField":123}"#;
    assert!(matches!(
        from_json(pool, desc, with_unknown, RedactionMode::None),
        Err(JsonError::UnknownField { .. })
    ));
    let relaxed = JsonDecodeOptions::new().ignore_unknown_fields(true);
    let node =
        protoarc_wire::from_json_node(pool, desc, with_unknown, RedactionMode::None, &relaxed)
            .unwrap();
    assert_eq!(
        node.fields().get(&1),
        Some(&FieldValue::String(Arc::from("ok")))
    );
}

#[test]
fn json_multirep_cow_fork_preserves_untouched_subtree_slices_and_syncs_arena() {
    let (_, pool) = compile_test_fds();
    let pool = Arc::new(pool.clone());
    let desc = pool.message_by_name("test.jsonrep.Document").unwrap();

    // Build a JSON document with 1 primary item + 16 array items + 16 map items = 33 nested subtrees.
    let mut items_json = Vec::new();
    for i in 0..16 {
        items_json.push(format!(
            r#"{{ "title": "item-{i}", "balance": "{bal}", "status": "STATUS_ACTIVE" }}"#,
            bal = (i as i64) * 100
        ));
    }
    let mut map_json = Vec::new();
    for i in 0..16 {
        map_json.push(format!(
            r#""m{i:02}": {{ "title": "mapped-{i}", "balance": "{bal}" }}"#,
            bal = (i as i64) * 1000
        ));
    }
    let raw_str = format!(
        r#"{{
          "docId": "stress-doc",
          "revision": "1",
          "primary": {{ "title": "root-primary", "balance": "777" }},
          "items": [{}],
          "byKey": {{{}}}
        }}"#,
        items_json.join(", "),
        map_json.join(", ")
    );
    let raw_bytes = Bytes::from(raw_str.into_bytes());
    let raw_start = raw_bytes.as_ptr() as usize;
    let raw_end = raw_start + raw_bytes.len();

    let arena = Arc::new(RepArena::new());
    let doc_fp = schema_fingerprint(&pool, desc);
    let doc_kind = CrepKind::proto_message_with_schema("test.jsonrep.Document", doc_fp);
    // Register eager materializers for ProtoWire and ProtoJson(default) in the arena!
    {
        let p_wire = Arc::clone(&pool);
        arena.register_encoder(
            doc_kind.clone(),
            RepId::ProtoWire,
            Arc::new(move |node| {
                let d = p_wire.message_by_name("test.jsonrep.Document").unwrap();
                let bytes = CanonicalScheme.encode_node(&p_wire, d, node).map_err(|e| {
                    RepError::Encode {
                        rep: RepId::ProtoWire,
                        detail: e.to_string(),
                    }
                })?;
                Ok(Bytes::from(bytes))
            }),
        );
        let p_json = Arc::clone(&pool);
        arena.register_encoder(
            doc_kind.clone(),
            RepId::ProtoJson(JsonRepParams::default()),
            Arc::new(move |node| {
                let d = p_json.message_by_name("test.jsonrep.Document").unwrap();
                let bytes = to_json(&p_json, d, node).map_err(|e| RepError::Encode {
                    rep: RepId::ProtoJson(JsonRepParams::default()),
                    detail: e.to_string(),
                })?;
                Ok(Bytes::from(bytes))
            }),
        );
    }

    let opts = JsonDecodeOptions::new().with_arena(Arc::clone(&arena));
    let multi =
        from_json_multirep(&pool, desc, raw_bytes.clone(), RedactionMode::None, &opts).unwrap();

    // 1 root + 1 primary + 16 repeated items + 16 map entries = 34 resident JsonRaw subtrees!
    assert_eq!(multi.count_resident_subtrees(&RepId::JsonRaw), 34);

    // Every slice is a zero-copy subslice inside the original incoming `raw_bytes` buffer!
    let item5_path = FieldPath::new(vec![PathStep::index(6, 5)]);
    let item5_slice_before = multi.get_subtree_rep(&item5_path, &RepId::JsonRaw).unwrap();
    let ptr_before = item5_slice_before.as_ptr() as usize;
    assert!(ptr_before >= raw_start && ptr_before < raw_end);

    // Mutate ONE field inside `items[9].balance` via standard ProtoArc FieldDiff!
    let diff = FieldDiff::new(vec![FieldEdit {
        path: FieldPath::new(vec![PathStep::index(6, 9), PathStep::field(2)]),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(999_999))),
    }]);
    let forked = multi.fork_multirep(&diff).unwrap();

    // Root and items[9] had their stale JsonRaw cleared; untouched items[5] keeps exact pointer!
    assert!(forked.rep_tree().get(&RepId::JsonRaw).is_none());
    let item9_path = FieldPath::new(vec![PathStep::index(6, 9)]);
    assert!(
        forked
            .get_subtree_rep(&item9_path, &RepId::JsonRaw)
            .is_none()
    );

    let item5_slice_after = forked
        .get_subtree_rep(&item5_path, &RepId::JsonRaw)
        .unwrap();
    assert_eq!(item5_slice_after.as_ptr(), item5_slice_before.as_ptr());

    let map03_path = FieldPath::new(vec![PathStep::key(7, MapKey::String("m03".into()))]);
    assert!(
        forked
            .get_subtree_rep(&map03_path, &RepId::JsonRaw)
            .is_some()
    );

    // Emit JSON from `forked` with subtree splicing enabled:
    // 32 untouched nested subtrees (primary + 15 items + 16 map entries) MUST be spliced verbatim,
    // and only 2 nodes (root + items[9]) re-encoded!
    let emit_opts = JsonEncodeOptions::new().reuse_mode(JsonReuseMode::CanonicalOrRaw);
    let (spliced_json, stats) = to_json_multirep(&pool, desc, &forked, &emit_opts).unwrap();
    assert_eq!(stats.subtrees_reused, 32);
    assert_eq!(stats.subtrees_encoded, 2);
    assert!(stats.bytes_reused > stats.bytes_encoded);

    // Re-parsing the spliced JSON MUST match the canonical TreeHash of `forked` bit-for-bit!
    let reparsed = from_json(&pool, desc, &spliced_json, RedactionMode::None).unwrap();
    assert_eq!(reparsed.tree_hash(), forked.try_tree_hash().unwrap());

    // Now test `fork_and_sync` updating multiple demanded mreps (`ProtoWire` + `ProtoJson(default)`)
    // in the shared `RepArena` tied to the new canonical `crep`!
    let default_pj = RepId::ProtoJson(JsonRepParams::default());
    let demand = RepDemand::new()
        .with(RepId::ProtoWire)
        .with(default_pj.clone());
    let diff2 = FieldDiff::new(vec![FieldEdit {
        path: FieldPath::fields(&[2]),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(2))),
    }]);
    let synced = forked.fork_and_sync(&diff2, &demand).unwrap();
    let new_crep = synced.crep_id().unwrap();
    assert_eq!(new_crep.kind, doc_kind);

    let reps = arena.reps_for(&new_crep);
    assert!(reps.contains_key(&RepId::ProtoWire));
    assert!(reps.contains_key(&default_pj));

    // Verify both arena mreps decode to the exact same canonical `new_crep.hash`!
    let from_w = from_wire(&pool, desc, &reps[&RepId::ProtoWire], RedactionMode::None).unwrap();
    let from_j = from_json(&pool, desc, &reps[&default_pj], RedactionMode::None).unwrap();
    assert_eq!(from_w.tree_hash(), new_crep.hash);
    assert_eq!(from_j.tree_hash(), new_crep.hash);

    // ProtoTree API works seamlessly on MultiRepArc.
    assert_eq!(
        synced
            .get(&FieldPath::fields(&[2]))
            .unwrap()
            .unwrap()
            .as_scalar(),
        Some(Scalar::Uint64(2))
    );
}

#[test]
fn draft_2020_12_json_schema_extracts_types_comments_oneofs_and_cycles() {
    let (fds, pool) = compile_test_fds();
    let desc = pool.message_by_name("test.jsonrep.Document").unwrap();

    let schema =
        message_to_json_schema_with_fds(pool, fds, desc, &JsonSchemaOptions::new()).unwrap();

    assert_eq!(
        schema.get("$schema").and_then(|v| v.as_str()),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert_eq!(schema.get("type").and_then(|v| v.as_str()), Some("object"));
    assert!(
        schema
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap()
            .contains("Top-level document")
    );

    let props = schema
        .get("properties")
        .and_then(|v| v.as_object())
        .unwrap();
    assert!(props.contains_key("docId"));
    assert!(props.contains_key("revision"));
    assert!(props.contains_key("primary"));
    assert!(props.contains_key("items"));
    assert!(props.contains_key("byKey"));
    // Recursive `parent` uses Draft 2020-12 root self-reference `"#"` (never a dangling `$defs` ref).
    assert_eq!(
        props["parent"].get("$ref").and_then(|v| v.as_str()),
        Some("#")
    );
    // Verify EVERY `$ref` anywhere in the schema resolves either to `"#"` or to an entry in `$defs`.
    fn assert_all_refs_resolve(
        val: &protoarc_wire::JsonValue,
        defs: &std::collections::BTreeMap<String, protoarc_wire::JsonValue>,
    ) {
        match val {
            protoarc_wire::JsonValue::Object(map) => {
                if let Some(protoarc_wire::JsonValue::String(r)) = map.get("$ref")
                    && r != "#"
                {
                    let key = r
                        .strip_prefix("#/$defs/")
                        .expect("$ref must be `#` or `#/$defs/<name>`");
                    assert!(defs.contains_key(key), "dangling $ref `{r}` not in $defs");
                }
                for v in map.values() {
                    assert_all_refs_resolve(v, defs);
                }
            }
            protoarc_wire::JsonValue::Array(items) => {
                for item in items {
                    assert_all_refs_resolve(item, defs);
                }
            }
            _ => {}
        }
    }
    let defs_check = schema.get("$defs").and_then(|v| v.as_object()).unwrap();
    assert_all_refs_resolve(&schema, defs_check);
    // Real oneof exclusivity constraint emitted under `allOf`.
    assert!(
        schema
            .get("allOf")
            .and_then(|v| v.as_array())
            .unwrap()
            .len()
            == 1
    );

    // Nested `$defs` holds `test.jsonrep.Item` with its field comments and enum values.
    let defs = schema.get("$defs").and_then(|v| v.as_object()).unwrap();
    let item_def = &defs["test.jsonrep.Item"];
    let item_props = item_def.get("properties").unwrap().as_object().unwrap();
    assert_eq!(
        item_props["title"]
            .get("description")
            .and_then(|v| v.as_str()),
        Some("Unique item title.")
    );
    assert_eq!(
        item_props["payload"]
            .get("contentEncoding")
            .and_then(|v| v.as_str()),
        Some("base64")
    );
    let enum_vals = item_props["status"]
        .get("enum")
        .and_then(|v| v.as_array())
        .unwrap();
    assert_eq!(enum_vals.len(), 3);

    // Round-trip encoded JSON Schema string parses cleanly as strict RFC 8259 JSON.
    let rendered = protoarc_wire::encode_json_value(&schema);
    let reparsed = parse_json_value(rendered.as_bytes()).unwrap();
    assert_eq!(reparsed, schema);
}

#[test]
fn schemaless_json_in_proto_crep_is_canonical_for_all_equivalent_json() {
    // 1. Exact decimal canonicalizer invariants (no f64 precision loss).
    assert_eq!(canonicalize_json_number("-0.0").unwrap(), "0");
    assert_eq!(canonicalize_json_number("0e99").unwrap(), "0");
    assert_eq!(canonicalize_json_number("1.000").unwrap(), "1");
    assert_eq!(canonicalize_json_number("1e0").unwrap(), "1");
    assert_eq!(canonicalize_json_number("10e-1").unwrap(), "1");
    assert_eq!(canonicalize_json_number("5e-1").unwrap(), "0.5");
    assert_eq!(canonicalize_json_number("0.500").unwrap(), "0.5");
    assert_eq!(
        canonicalize_json_number("9007199254740993").unwrap(),
        "9007199254740993"
    );
    assert_eq!(canonicalize_json_number("10e99").unwrap(), "1e100");
    assert_eq!(canonicalize_json_number("0.1e101").unwrap(), "1e100");

    // 2. Two syntactically different but semantically equivalent RFC 8259 JSON documents
    //    produce the exact same canonical `CrepKind::JsonValue` TreeHash!
    let json_1 = br#"{
      "z": -0.0,
      "b": 1.00,
      "a": "\u0068\u0069",
      "half": 5e-1,
      "big": 9007199254740993,
      "emptyArr": [],
      "emptyObj": {},
      "nested": { "y": true, "x": null }
    }"#;
    let json_2 = br#"{"nested":{"x":null,"y":true},"emptyObj":{},"emptyArr":[],"big":9007199254740993,"half":0.50,"a":"hi","b":1e0,"z":0e5}"#;

    let arc_1 = from_json_value_crep(json_1, RedactionMode::None).unwrap();
    let arc_2 = from_json_value_crep(json_2, RedactionMode::None).unwrap();
    assert_eq!(arc_1.tree_hash(), arc_2.tree_hash());

    // Canonical re-emission is byte-for-byte identical for both inputs.
    assert_eq!(
        to_json_value_crep(arc_1.root()).unwrap(),
        to_json_value_crep(arc_2.root()).unwrap()
    );

    // 3. Structural distinctness: null, false, 0, "", [], {} all have 6 distinct TreeHashes,
    //    and 9007199254740993 != 9007199254740992 (no f64 precision collapse).
    let distinct: Vec<_> = [
        b"null".as_slice(),
        b"false",
        b"0",
        b"\"\"",
        b"[]",
        b"{}",
        b"9007199254740992",
        b"9007199254740993",
    ]
    .into_iter()
    .map(|raw| {
        from_json_value_crep(raw, RedactionMode::None)
            .unwrap()
            .tree_hash()
    })
    .collect();
    let unique: std::collections::BTreeSet<_> = distinct.iter().copied().collect();
    assert_eq!(unique.len(), distinct.len());

    // 4. Contrast `CrepKind::JsonValue` vs `CrepKind::ProtoMessage` on the SAME JSON pair:
    //    camelCase+string-int64 vs snake_case+number-int64 are DIFFERENT untyped JSON docs
    //    (different `CrepKind::JsonValue` creps), yet the EXACT SAME typed `Document` proto
    //    (identical `CrepKind::ProtoMessage` crep)! Both coexist in one `RepArena` via `CrepId`.
    let (_, pool) = compile_test_fds();
    let desc = pool.message_by_name("test.jsonrep.Document").unwrap();
    let j_camel = Bytes::from_static(br#"{"docId":"x","revision":"42"}"#);
    let j_snake = Bytes::from_static(br#"{"doc_id":"x","revision":42}"#);

    let arena = Arc::new(RepArena::new());
    let u_camel = from_json_value_multirep(
        j_camel.clone(),
        RedactionMode::None,
        Some(Arc::clone(&arena)),
    )
    .unwrap();
    let u_snake = from_json_value_multirep(
        j_snake.clone(),
        RedactionMode::None,
        Some(Arc::clone(&arena)),
    )
    .unwrap();
    assert_ne!(u_camel.crep_id().unwrap(), u_snake.crep_id().unwrap());
    assert_eq!(*u_camel.crep_kind(), CrepKind::JsonValue);

    let t_opts = JsonDecodeOptions::new().with_arena(Arc::clone(&arena));
    let t_camel = from_json_multirep(pool, desc, j_camel, RedactionMode::None, &t_opts).unwrap();
    let t_snake = from_json_multirep(pool, desc, j_snake, RedactionMode::None, &t_opts).unwrap();
    assert_eq!(t_camel.crep_id().unwrap(), t_snake.crep_id().unwrap());
    let doc_fp = schema_fingerprint(pool, desc);
    assert_eq!(
        t_camel.crep_id().unwrap(),
        CrepId::proto_message_with_schema(
            "test.jsonrep.Document",
            doc_fp,
            t_snake.try_tree_hash().unwrap()
        )
    );

    // 5. Schemaless `CrepKind::JsonValue` MultiRep COW fork splices untouched sub-objects verbatim!
    let mut entries = Vec::new();
    for i in 0..20 {
        entries.push(format!(
            r#""k{i:02}": {{ "val": {i}, "label": "row-{i}" }}"#
        ));
    }
    let big_raw = Bytes::from(format!("{{ {} }}", entries.join(", ")).into_bytes());
    let big_multi = from_json_value_multirep(big_raw, RedactionMode::None, None).unwrap();

    // Mutate only `k07.val` from 7 -> 7777 via canonical `json_crep_number_path`.
    let k03_path = json_crep_object_path(&["k03"]);
    let k03_ptr_before = big_multi
        .get_subtree_rep(&k03_path, &RepId::JsonRaw)
        .unwrap()
        .as_ptr();

    let diff = FieldDiff::new(vec![FieldEdit {
        path: json_crep_number_path(&["k07", "val"]),
        op: EditOp::Set(FieldValue::String(Arc::from("7777"))),
    }]);
    let forked = big_multi.fork_multirep(&diff).unwrap();

    // k03 keeps its exact zero-copy slice pointer; k07 was invalidated.
    assert_eq!(
        forked
            .get_subtree_rep(&k03_path, &RepId::JsonRaw)
            .unwrap()
            .as_ptr(),
        k03_ptr_before
    );
    assert!(
        forked
            .get_subtree_rep(&json_crep_object_path(&["k07"]), &RepId::JsonRaw)
            .is_none()
    );

    let (emitted, stats) = to_json_value_multirep(&forked, JsonReuseMode::CanonicalOrRaw).unwrap();
    // 19 untouched kXX objects + k07.label string = 20 reused subtrees!
    assert_eq!(stats.subtrees_reused, 20);
    assert!(stats.bytes_reused > stats.bytes_encoded);
    assert_eq!(
        from_json_value_crep(&emitted, RedactionMode::None)
            .unwrap()
            .tree_hash(),
        forked.try_tree_hash().unwrap()
    );
}

#[test]
fn bipartite_crep_mrep_storage_index_commit_cold_query_verify_and_gc() {
    let (_, pool) = compile_test_fds();
    let desc = pool.message_by_name("test.jsonrep.Document").unwrap();
    let sha = Sha256Alg::new();

    let j_camel = Bytes::from_static(br#"{"docId":"x","revision":"42"}"#);
    let j_snake = Bytes::from_static(br#"{"doc_id":"x","revision":42}"#);
    // Adversarial payload literally starting with ProtoArc node magic `PA3M` to test `PARM` framing!
    let adv_payload = Bytes::from_static(b"PA3M-arbitrary-foreign-bytes");

    let doc_arc = from_json(pool, desc, &j_camel, RedactionMode::None).unwrap();
    let wire_bytes =
        Bytes::from(to_wire_with_scheme(&CanonicalScheme, pool, desc, &doc_arc).unwrap());

    let crep_doc = CrepId::proto_message("test.jsonrep.Document", doc_arc.tree_hash());
    let crep_json_camel = CrepId::json_value(
        from_json_value_crep(&j_camel, RedactionMode::None)
            .unwrap()
            .tree_hash(),
    );
    let crep_json_snake = CrepId::json_value(
        from_json_value_crep(&j_snake, RedactionMode::None)
            .unwrap()
            .tree_hash(),
    );
    let crep_raw_camel = CrepId::opaque_bytes(sha.hash_parts(&[&j_camel]));
    let crep_adv = CrepId::opaque_bytes(sha.hash_parts(&[&adv_payload]));

    // Build bipartite links in RepArena:
    // - mrep_camel links to 3 distinct creps (OpaqueBytes, JsonValue(camel), ProtoMessage(Document))
    // - mrep_snake links to 2 distinct creps (JsonValue(snake), ProtoMessage(Document))
    // - mrep_wire  links to ProtoMessage(Document)
    // - mrep_adv   links to crep_adv (tests FullScan safety on `PA3M`-prefixed payload)
    let arena = RepArena::new();
    let mrep_camel = arena.intern_mrep(RepId::JsonRaw, j_camel.clone());
    arena.link(crep_raw_camel.clone(), mrep_camel.clone());
    arena.link(crep_json_camel.clone(), mrep_camel.clone());
    arena.link(crep_doc.clone(), mrep_camel.clone());

    let mrep_snake = arena.intern_mrep(RepId::JsonRaw, j_snake.clone());
    arena.link(crep_json_snake.clone(), mrep_snake.clone());
    arena.link(crep_doc.clone(), mrep_snake.clone());

    let mrep_wire = arena.attach(crep_doc.clone(), RepId::ProtoWire, wire_bytes.clone());
    let mrep_adv = arena.attach(
        crep_adv.clone(),
        RepId::Custom("foreign-pa3m".into()),
        adv_payload.clone(),
    );

    // 4 distinct realized buffers stored once, 7 bidirectional links!
    let stats = arena.stats();
    assert_eq!(stats.mreps_resident, 4);
    assert_eq!(stats.links, 7);

    // Reverse lookup: mrep_camel realizes all 3 distinct creps!
    let camel_creps = arena.creps_for_mrep(&mrep_camel);
    assert_eq!(camel_creps.len(), 3);
    assert!(camel_creps.contains(&crep_raw_camel));
    assert!(camel_creps.contains(&crep_json_camel));
    assert!(camel_creps.contains(&crep_doc));

    // Forward lookup: BOTH distinct JsonRaw spellings coexist under crep_doc!
    let raw_spellings = arena.mreps_for_crep_with_rep(&crep_doc, &RepId::JsonRaw);
    assert_eq!(raw_spellings.len(), 2);
    assert_eq!(arena.mreps_for_crep(&crep_doc).len(), 3); // 2 JsonRaw + 1 ProtoWire

    // 1-hop witnessed cross-crep lookup: JsonValue(camel) -> ProtoMessage(Document) via mrep_camel,
    // without falsely equating JsonValue(camel) and JsonValue(snake)!
    let witnessed = arena.witnessed_creps(
        &crep_json_camel,
        &CrepKind::proto_message("test.jsonrep.Document"),
    );
    assert_eq!(witnessed, vec![(crep_doc.clone(), mrep_camel.clone())]);
    let self_json = arena.witnessed_creps(&crep_json_camel, &CrepKind::JsonValue);
    assert_eq!(
        self_json,
        vec![(crep_json_camel.clone(), mrep_camel.clone())]
    );

    // Persist the entire bipartite OrderedProtoMap index + PARM blocks into a StorageProvider!
    let provider = MemProvider::new();
    let receipt = arena
        .commit_to_provider(&provider, "rep/main", SyncMode::Synced)
        .unwrap();
    assert_eq!(receipt.mreps_pinned, 4);
    assert_eq!(receipt.mreps_staged, 4);

    // FullScan integrity verification passes even with `PA3M`-prefixed foreign payload!
    provider.verify(VerifyMode::FullScan).unwrap();

    // Cold `SnapshotRepIndex` queries work directly against storage without loading full index!
    let snap = provider.snapshot().unwrap();
    let cold_idx = SnapshotRepIndex::open(&snap, "rep/main").unwrap();
    assert_eq!(cold_idx.index_root(), receipt.index_root);
    assert_eq!(cold_idx.creps_for_mrep(&mrep_camel).unwrap().len(), 3);
    assert_eq!(cold_idx.mreps_for_crep(&crep_doc).unwrap().len(), 3);
    assert_eq!(
        cold_idx.bytes_for_mrep(&mrep_adv).unwrap().as_deref(),
        Some(adv_payload.as_ref())
    );
    assert_eq!(
        cold_idx
            .witnessed_creps(
                &crep_json_snake,
                &CrepKind::proto_message("test.jsonrep.Document"),
            )
            .unwrap(),
        vec![(crep_doc.clone(), mrep_snake.clone())]
    );

    // Reload hot RepArena from snapshot and verify parity!
    let reloaded = RepArena::load_from_snapshot(&snap, "rep/main").unwrap();
    assert_eq!(reloaded.creps_for_mrep(&mrep_camel), camel_creps);
    assert_eq!(reloaded.bytes_for_mrep(&mrep_wire).unwrap(), wire_bytes);
    drop(snap);

    // GC survival: all 4 linked mreps survive `reclaim_unreachable`.
    let r1 = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .unwrap();
    assert_eq!(r1.blocks_reclaimed, 0);

    // Unlink `mrep_adv`, re-commit manifest, and verify `reclaim_unreachable` reclaims it!
    assert!(arena.unlink(&crep_adv, &mrep_adv));
    let receipt2 = arena
        .commit_to_provider(&provider, "rep/main", SyncMode::Synced)
        .unwrap();
    assert_eq!(receipt2.mreps_pinned, 3);

    let r2 = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .unwrap();
    assert!(r2.blocks_reclaimed >= 1);
    let snap2 = provider.snapshot().unwrap();
    let cold_idx2 = SnapshotRepIndex::open(&snap2, "rep/main").unwrap();
    assert!(cold_idx2.bytes_for_mrep(&mrep_adv).unwrap().is_none());
    assert!(cold_idx2.bytes_for_mrep(&mrep_camel).unwrap().is_some());
    let _: MrepId = mrep_wire;
}

#[test]
fn multirep_p0_regressions_cross_type_aliasing_repeated_remove_and_canonical_cache() {
    let (_, pool) = compile_test_fds();
    let env_desc = pool
        .message_by_name("test.jsonrep.DualPayloadEnvelope")
        .unwrap();
    let doc_desc = pool.message_by_name("test.jsonrep.Document").unwrap();

    // P0-1: Two distinct nested message types (`AlphaPayload` and `BetaPayload`) holding the
    // exact same field number (#1) and string value ("shared") MUST NOT collide in `RepArena` or
    // cross-splice wrong JSON field names!
    let arena = Arc::new(RepArena::new());
    let env_raw = Bytes::from_static(
        br#"{ "alpha": { "alphaName": "shared" }, "beta": { "betaLabel": "shared" } }"#,
    );
    let env_multi = from_json_multirep(
        pool,
        env_desc,
        env_raw,
        RedactionMode::None,
        &JsonDecodeOptions::new().with_arena(Arc::clone(&arena)),
    )
    .unwrap();
    let alpha_hash = env_multi
        .as_arc()
        .root()
        .fields()
        .get(&1)
        .and_then(|fv| match fv {
            FieldValue::Message(protoarc_tree::NodeRef::Hot(n)) => Some(n.tree_hash()),
            _ => None,
        })
        .unwrap();
    let beta_hash = env_multi
        .as_arc()
        .root()
        .fields()
        .get(&2)
        .and_then(|fv| match fv {
            FieldValue::Message(protoarc_tree::NodeRef::Hot(n)) => Some(n.tree_hash()),
            _ => None,
        })
        .unwrap();
    // Same structural field #1 -> identical TreeHash, distinct schema-fingerprinted CrepKind!
    assert_eq!(alpha_hash, beta_hash);
    let alpha_fp = schema_fingerprint(
        pool,
        pool.message_by_name("test.jsonrep.AlphaPayload").unwrap(),
    );
    let beta_fp = schema_fingerprint(
        pool,
        pool.message_by_name("test.jsonrep.BetaPayload").unwrap(),
    );
    assert_ne!(alpha_fp, beta_fp);
    assert_eq!(
        arena
            .get(
                &CrepId::proto_message_with_schema(
                    "test.jsonrep.AlphaPayload",
                    alpha_fp,
                    alpha_hash
                ),
                &RepId::JsonRaw
            )
            .as_deref(),
        Some(br#"{ "alphaName": "shared" }"#.as_slice())
    );
    assert_eq!(
        arena
            .get(
                &CrepId::proto_message_with_schema("test.jsonrep.BetaPayload", beta_fp, beta_hash),
                &RepId::JsonRaw
            )
            .as_deref(),
        Some(br#"{ "betaLabel": "shared" }"#.as_slice())
    );
    // Re-encoding `env_multi` after invalidating root must emit alphaName for alpha and betaLabel for beta!
    let mutated_env = env_multi
        .fork_multirep(&FieldDiff::new(vec![FieldEdit {
            path: FieldPath::fields(&[1, 1]),
            op: EditOp::Set(FieldValue::String(Arc::from("updated"))),
        }]))
        .unwrap();
    let (env_out, _) = to_json_multirep(
        pool,
        env_desc,
        &mutated_env,
        &JsonEncodeOptions::new().reuse_mode(JsonReuseMode::CanonicalOrRaw),
    )
    .unwrap();
    let env_parsed = parse_json_value(&env_out).unwrap();
    assert_eq!(
        env_parsed.get("alpha").unwrap(),
        &parse_json_value(br#"{"alphaName":"updated"}"#).unwrap()
    );
    assert_eq!(
        env_parsed.get("beta").unwrap(),
        &parse_json_value(br#"{"betaLabel":"shared"}"#).unwrap()
    );

    // P0-3: Splicing non-canonical `JsonRaw` children under `CanonicalOrRaw` must NEVER poison
    // `RepId::ProtoJson(default)` in `RepArena`, and non-default `JsonEncodeOptions` must cache
    // independently under their own `JsonRepParams` without cross-contamination!
    let doc_arena = Arc::new(RepArena::new());
    let pretty_doc = Bytes::from_static(
        br#"{ "docId": "d1", "revision": "10", "primary": { "balance": "7", "title": "P" } }"#,
    );
    let doc_multi = from_json_multirep(
        pool,
        doc_desc,
        pretty_doc,
        RedactionMode::None,
        &JsonDecodeOptions::new().with_arena(Arc::clone(&doc_arena)),
    )
    .unwrap();
    let doc_forked = doc_multi
        .fork_multirep(&FieldDiff::new(vec![FieldEdit {
            path: FieldPath::fields(&[1]),
            op: EditOp::Set(FieldValue::String(Arc::from("d2"))),
        }]))
        .unwrap();
    let (mixed_bytes, _) = to_json_multirep(
        pool,
        doc_desc,
        &doc_forked,
        &JsonEncodeOptions::new()
            .reuse_mode(JsonReuseMode::CanonicalOrRaw)
            .cache_canonical_in_arena(true),
    )
    .unwrap();
    assert!(
        std::str::from_utf8(&mixed_bytes)
            .unwrap()
            .contains(r#"{ "balance": "7", "title": "P" }"#),
        "raw child should be spliced"
    );
    // Parent contains non-canonical JsonRaw child -> MUST NOT be cached under ProtoJson(default)!
    let default_pj = RepId::ProtoJson(JsonRepParams::default());
    assert!(
        doc_arena
            .get(&doc_forked.crep_id().unwrap(), &default_pj)
            .is_none()
    );

    // Emit with `CanonicalOnly` -> cleanly encodes & caches true canonical ProtoJson(default)!
    let (canon_bytes, _) = to_json_multirep(
        pool,
        doc_desc,
        &doc_forked,
        &JsonEncodeOptions::new()
            .reuse_mode(JsonReuseMode::CanonicalOnly)
            .cache_canonical_in_arena(true),
    )
    .unwrap();
    JsonScheme::new()
        .check(pool, doc_desc, &canon_bytes)
        .unwrap();
    assert!(
        doc_arena
            .get(&doc_forked.crep_id().unwrap(), &default_pj)
            .is_some()
    );

    // Non-default options (`use_proto_names` + numeric int64) must NOT reuse cached camelCase/string slices,
    // and MUST cache under their own `JsonRepParams` so a second call hits!
    let alt_opts = JsonEncodeOptions::new()
        .use_proto_names(true)
        .emit_int64_as_strings(false)
        .reuse_mode(JsonReuseMode::CanonicalOrRaw);
    let (proto_named, stats_pn) = to_json_multirep(pool, doc_desc, &doc_forked, &alt_opts).unwrap();
    assert_eq!(stats_pn.subtrees_reused, 0);
    let pn_str = std::str::from_utf8(&proto_named).unwrap();
    assert!(pn_str.contains(r#""doc_id":"d2""#));
    assert!(pn_str.contains(r#""revision":10"#));
    assert!(pn_str.contains(r#""balance":7"#));

    let (proto_named_2, stats_pn_2) =
        to_json_multirep(pool, doc_desc, &doc_forked, &alt_opts).unwrap();
    assert_eq!(proto_named_2, proto_named);
    assert_eq!(stats_pn_2.subtrees_reused, 1);

    // P0-1: `[A, B, C]` removing index 0 MUST shift `B` -> 0 and `C` -> 1 while preserving their
    // original zero-copy slice pointers (producing `[B, C]`, never `[B, B]`)!
    let list_raw = Bytes::from_static(
        br#"{"docId":"list","items":[{"title":"A"},{"title":"B"},{"title":"C"}]}"#,
    );
    let list_multi = from_json_multirep(
        pool,
        doc_desc,
        list_raw,
        RedactionMode::None,
        &JsonDecodeOptions::new(),
    )
    .unwrap();
    let ptr_b_before = list_multi
        .get_subtree_rep(
            &FieldPath::new(vec![PathStep::index(6, 1)]),
            &RepId::JsonRaw,
        )
        .unwrap()
        .as_ptr();
    let ptr_c_before = list_multi
        .get_subtree_rep(
            &FieldPath::new(vec![PathStep::index(6, 2)]),
            &RepId::JsonRaw,
        )
        .unwrap()
        .as_ptr();
    let list_after_remove = list_multi
        .fork_multirep(&FieldDiff::new(vec![FieldEdit::remove(FieldPath::new(
            vec![PathStep::index(6, 0)],
        ))]))
        .unwrap();
    assert_eq!(
        list_after_remove
            .get_subtree_rep(
                &FieldPath::new(vec![PathStep::index(6, 0)]),
                &RepId::JsonRaw
            )
            .unwrap()
            .as_ptr(),
        ptr_b_before
    );
    assert_eq!(
        list_after_remove
            .get_subtree_rep(
                &FieldPath::new(vec![PathStep::index(6, 1)]),
                &RepId::JsonRaw
            )
            .unwrap()
            .as_ptr(),
        ptr_c_before
    );
    assert!(
        list_after_remove
            .get_subtree_rep(
                &FieldPath::new(vec![PathStep::index(6, 2)]),
                &RepId::JsonRaw
            )
            .is_none()
    );
    let (after_remove_json, stats_rm) = to_json_multirep(
        pool,
        doc_desc,
        &list_after_remove,
        &JsonEncodeOptions::new().reuse_mode(JsonReuseMode::CanonicalOrRaw),
    )
    .unwrap();
    assert_eq!(stats_rm.subtrees_reused, 2);
    assert_eq!(
        std::str::from_utf8(&after_remove_json).unwrap(),
        r#"{"docId":"list","items":[{"title":"B"},{"title":"C"}]}"#
    );
    let fresh_json = to_json(pool, doc_desc, list_after_remove.as_arc().root()).unwrap();
    assert_eq!(after_remove_json.as_ref(), fresh_json.as_slice());

    // P1: Strict ProtoJSON edge cases (camelCase+snake_case duplicate rejected, int64 1e3 accepted,
    // non-canonical base64 trailing bits & mixed alphabets rejected).
    assert!(matches!(
        from_json(
            pool,
            doc_desc,
            br#"{"doc_id":"a","docId":"b"}"#,
            RedactionMode::None
        ),
        Err(JsonError::DuplicateKey { .. })
    ));
    let sci_doc = from_json(
        pool,
        doc_desc,
        br#"{"revision":1e3,"primary":{"balance":"2.5e3"}}"#,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(
        sci_doc.root().fields().get(&2),
        Some(&FieldValue::Scalar(Scalar::Uint64(1000)))
    );
    assert!(matches!(
        from_json(
            pool,
            doc_desc,
            br#"{"primary":{"payload":"AB=="}}"#,
            RedactionMode::None
        ),
        Err(JsonError::InvalidBase64 { .. })
    ));
    assert!(matches!(
        from_json(
            pool,
            doc_desc,
            br#"{"primary":{"payload":"ab+_"}}"#,
            RedactionMode::None
        ),
        Err(JsonError::InvalidBase64 { .. })
    ));
}

fn compile_adhoc_pool(tag: &str, proto_src: &str) -> buffa_descriptor::DescriptorPool {
    let tmp = std::env::temp_dir().join(format!("protoarc_adhoc_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let proto_path = tmp.join("schema.proto");
    let fds_path = tmp.join("schema.fds");
    std::fs::write(&proto_path, proto_src).unwrap();
    let protoc = protoc_bin_vendored::protoc_bin_path().unwrap();
    let out = Command::new(protoc)
        .arg(format!("--proto_path={}", tmp.display()))
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg("schema.proto")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "protoc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fds = std::fs::read(&fds_path).unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    buffa_descriptor::DescriptorPool::decode(&fds).unwrap()
}

/// Acceptance Criterion 1: Differential randomized serialization across 200+ forks, repeated
/// element removals, map edits, nested updates, and all 4 `JsonRepParams` combinations.
#[test]
fn differential_randomized_forks_deletions_and_encoding_options() {
    let (_, pool) = compile_test_fds();
    let desc = pool.message_by_name("test.jsonrep.Document").unwrap();
    let arena = Arc::new(RepArena::new());

    // Simple deterministic LCG PRNG.
    let mut seed: u64 = 0x5EED_CAFE_BABE_1234;
    let mut next_u64 = || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    let raw = Bytes::from_static(
        br#"{
          "docId": "diff-root",
          "revision": "100",
          "primary": { "title": "P0", "balance": "11" },
          "items": [
            { "title": "I0", "balance": "10" },
            { "title": "I1", "balance": "20" },
            { "title": "I2", "balance": "30" },
            { "title": "I3", "balance": "40" },
            { "title": "I4", "balance": "50" },
            { "title": "I5", "balance": "60" }
          ],
          "byKey": {
            "a": { "title": "MA", "balance": "101" },
            "b": { "title": "MB", "balance": "202" },
            "c": { "title": "MC", "balance": "303" }
          }
        }"#,
    );

    let mut branches = vec![
        from_json_multirep(
            pool,
            desc,
            raw,
            RedactionMode::None,
            &JsonDecodeOptions::new().with_arena(Arc::clone(&arena)),
        )
        .unwrap(),
    ];

    let param_combos = [(false, true), (false, false), (true, true), (true, false)];

    for step in 0..200usize {
        let base_idx = (next_u64() as usize) % branches.len();
        let base = &branches[base_idx];

        let cur_len = match base.as_arc().root().fields().get(&6) {
            Some(FieldValue::Repeated(v)) => v.len(),
            _ => 0,
        };

        let mut edits = Vec::new();
        let action = (next_u64() as usize) % 6;
        match action {
            0 if cur_len > 0 => {
                // Remove random index from repeated `items`.
                let idx = (next_u64() as usize) % cur_len;
                edits.push(FieldEdit::remove(FieldPath::new(vec![PathStep::index(
                    6, idx,
                )])));
            }
            1 if cur_len >= 2 => {
                // Multi-edit: remove first index, then mutate newly shifted index 0!
                edits.push(FieldEdit::remove(FieldPath::new(vec![PathStep::index(
                    6, 0,
                )])));
                edits.push(FieldEdit {
                    path: FieldPath::new(vec![PathStep::index(6, 0), PathStep::field(2)]),
                    op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(step as i64 * 7))),
                });
            }
            2 if cur_len > 0 => {
                // Mutate nested field inside random array element.
                let idx = (next_u64() as usize) % cur_len;
                edits.push(FieldEdit {
                    path: FieldPath::new(vec![PathStep::index(6, idx), PathStep::field(1)]),
                    op: EditOp::Set(FieldValue::String(Arc::from(format!("I-mod-{step}")))),
                });
            }
            3 => {
                // Upsert or remove a map entry in `by_key`.
                let key = ["a", "b", "c", "d"][(next_u64() as usize) % 4];
                if next_u64() % 2 == 0 {
                    let node = ProtoNode::new(
                        RedactionMode::None,
                        std::collections::BTreeMap::from([
                            (1, FieldValue::String(Arc::from(format!("M-{step}")))),
                            (2, FieldValue::Scalar(Scalar::Int64(step as i64))),
                        ]),
                        Vec::new(),
                    );
                    edits.push(FieldEdit {
                        path: FieldPath::new(vec![PathStep::key(7, MapKey::String(key.into()))]),
                        op: EditOp::Set(FieldValue::Message(NodeRef::Hot(Arc::new(node)))),
                    });
                } else {
                    edits.push(FieldEdit::remove(FieldPath::new(vec![PathStep::key(
                        7,
                        MapKey::String(key.into()),
                    )])));
                }
            }
            4 => {
                // Mutate scalar revision + primary balance.
                edits.push(FieldEdit {
                    path: FieldPath::fields(&[2]),
                    op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(1000 + step as u64))),
                });
                edits.push(FieldEdit {
                    path: FieldPath::fields(&[5, 2]),
                    op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(-(step as i64)))),
                });
            }
            _ => {
                // Replace whole `items` field with fresh 3 elements so arrays replenish.
                let fresh: Vec<FieldValue> = (0..3)
                    .map(|i| {
                        FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(
                            RedactionMode::None,
                            std::collections::BTreeMap::from([
                                (1, FieldValue::String(Arc::from(format!("R-{step}-{i}")))),
                                (2, FieldValue::Scalar(Scalar::Int64((step * 10 + i) as i64))),
                            ]),
                            Vec::new(),
                        ))))
                    })
                    .collect();
                edits.push(FieldEdit {
                    path: FieldPath::fields(&[6]),
                    op: EditOp::Set(FieldValue::Repeated(Arc::from(fresh))),
                });
            }
        }

        let forked = base.fork_multirep(&FieldDiff::new(edits)).unwrap();
        let expected_hash = forked.try_tree_hash().unwrap();

        // Check ALL 4 encoding option combinations!
        for &(use_proto_names, emit_int64_as_strings) in &param_combos {
            let fresh_opts = JsonEncodeOptions::new()
                .use_proto_names(use_proto_names)
                .emit_int64_as_strings(emit_int64_as_strings)
                .reuse_mode(JsonReuseMode::None);
            let expected_bytes =
                to_json_with_options(pool, desc, forked.as_arc().root(), &fresh_opts).unwrap();

            // `CanonicalOnly` MUST match fresh encoding byte-for-byte even with warm shared arena!
            let canon_opts = JsonEncodeOptions::new()
                .use_proto_names(use_proto_names)
                .emit_int64_as_strings(emit_int64_as_strings)
                .reuse_mode(JsonReuseMode::CanonicalOnly)
                .cache_canonical_in_arena(true);
            let (actual_canon, _) = to_json_multirep(pool, desc, &forked, &canon_opts).unwrap();
            assert_eq!(
                actual_canon.as_ref(),
                expected_bytes.as_slice(),
                "CanonicalOnly mismatch at step {step} (proto_names={use_proto_names}, int64_str={emit_int64_as_strings})"
            );

            // `CanonicalOrRaw` MUST always parse back to exact same canonical TreeHash, AND for
            // non-default options MUST match `expected_bytes` byte-for-byte!
            let raw_opts = JsonEncodeOptions::new()
                .use_proto_names(use_proto_names)
                .emit_int64_as_strings(emit_int64_as_strings)
                .reuse_mode(JsonReuseMode::CanonicalOrRaw)
                .cache_canonical_in_arena(true);
            let (actual_raw, _) = to_json_multirep(pool, desc, &forked, &raw_opts).unwrap();
            if use_proto_names || !emit_int64_as_strings {
                assert_eq!(actual_raw.as_ref(), expected_bytes.as_slice());
            } else {
                let reparsed = from_json(pool, desc, &actual_raw, RedactionMode::None).unwrap();
                assert_eq!(reparsed.tree_hash(), expected_hash);
            }
        }

        if branches.len() < 16 {
            branches.push(forked);
        } else {
            branches[step % 16] = forked;
        }
    }

    // Schemaless `CrepKind::JsonValue` array removal regression (`["A","B","C"]` remove 0 -> `["B","C"]`).
    let jv_raw = Bytes::from_static(br#"[{"k":"A"},{"k":"B"},{"k":"C"}]"#);
    let jv_multi = from_json_value_multirep(jv_raw, RedactionMode::None, None).unwrap();
    let jv_removed = jv_multi
        .fork_multirep(&FieldDiff::new(vec![FieldEdit::remove(FieldPath::new(
            vec![
                PathStep::field(json_crep_field::ARRAY),
                PathStep::index(json_crep_field::ARRAY_ELEMENTS, 0),
            ],
        ))]))
        .unwrap();
    let (jv_out, _) = to_json_value_multirep(&jv_removed, JsonReuseMode::CanonicalOrRaw).unwrap();
    assert_eq!(
        std::str::from_utf8(&jv_out).unwrap(),
        r#"[{"k":"B"},{"k":"C"}]"#
    );
}

/// Acceptance Criterion 2: Cross-schema isolation for two incompatible revisions sharing the exact
/// same fully-qualified protobuf message name (`test.versioned.Record`) in one shared `RepArena`.
#[test]
fn cross_schema_version_isolation_same_message_name_shared_arena() {
    let pool_v1 = compile_adhoc_pool(
        "v1",
        r#"
        edition = "2023";
        package test.versioned;
        message Record {
          string legacy_name = 1;
          int64 minor_amount = 2;
        }
        "#,
    );
    let pool_v2 = compile_adhoc_pool(
        "v2",
        r#"
        edition = "2023";
        package test.versioned;
        message Record {
          string display_title = 1;
          int64 total_units = 2;
        }
        "#,
    );
    let d1 = pool_v1.message_by_name("test.versioned.Record").unwrap();
    let d2 = pool_v2.message_by_name("test.versioned.Record").unwrap();
    assert_ne!(
        schema_fingerprint(&pool_v1, d1),
        schema_fingerprint(&pool_v2, d2)
    );

    let shared_arena = Arc::new(RepArena::new());
    let m1 = from_json_multirep(
        &pool_v1,
        d1,
        Bytes::from_static(br#"{"legacyName":"alpha","minorAmount":"42"}"#),
        RedactionMode::None,
        &JsonDecodeOptions::new().with_arena(Arc::clone(&shared_arena)),
    )
    .unwrap();
    let m2 = from_json_multirep(
        &pool_v2,
        d2,
        Bytes::from_static(br#"{"displayTitle":"alpha","totalUnits":"42"}"#),
        RedactionMode::None,
        &JsonDecodeOptions::new().with_arena(Arc::clone(&shared_arena)),
    )
    .unwrap();
    // Exact same structural ProtoNode TreeHash!
    assert_eq!(m1.try_tree_hash().unwrap(), m2.try_tree_hash().unwrap());
    // Distinct schema-fingerprinted CrepIds!
    assert_ne!(m1.crep_id().unwrap(), m2.crep_id().unwrap());

    // Populate CanonicalOnly caches for both in shared_arena and verify zero cross-leakage!
    let (out1, _) = to_json_multirep(&pool_v1, d1, &m1, &JsonEncodeOptions::new()).unwrap();
    let (out2, _) = to_json_multirep(&pool_v2, d2, &m2, &JsonEncodeOptions::new()).unwrap();
    assert_eq!(
        std::str::from_utf8(&out1).unwrap(),
        r#"{"legacyName":"alpha","minorAmount":"42"}"#
    );
    assert_eq!(
        std::str::from_utf8(&out2).unwrap(),
        r#"{"displayTitle":"alpha","totalUnits":"42"}"#
    );
}

/// Review 2 F1–F5 regression suite: overflow safety, unknown-field tainting, fail-closed cold/stub
/// WKT & stdarc.json encoding, strict scalar/float parsing, whole-field invalidation on nested
/// edits, un-interned link refusal, and corrupt PARM block verification on reload/read.
#[test]
fn review2_f1_to_f5_hardening_regressions() {
    let (_, pool) = compile_test_fds();
    let doc_desc = pool.message_by_name("test.jsonrep.Document").unwrap();
    let val_desc = pool.message_by_name("google.protobuf.Value").unwrap();
    let struct_desc = pool.message_by_name("google.protobuf.Struct").unwrap();
    let list_desc = pool.message_by_name("google.protobuf.ListValue").unwrap();

    // F1: Boundary exponents in `canonicalize_json_number` must NEVER panic or wrap!
    assert_eq!(
        canonicalize_json_number("12e9223372036854775807").unwrap(),
        "1.2e9223372036854775808"
    );
    assert_eq!(
        canonicalize_json_number("1e-9223372036854775808").unwrap(),
        "1e-9223372036854775808"
    );
    let _ = from_json_value_crep(
        br#"{"big":12e9223372036854775807,"small":1e-9223372036854775808}"#,
        RedactionMode::None,
    )
    .unwrap();
    assert!(matches!(
        canonicalize_json_number("1e999999999999999999999"),
        Err(JsonError::Syntax { .. })
    ));

    // F2: Stripped unknown fields under `ignore_unknown_fields(true)` MUST NOT be cached as
    // `RepId::JsonRaw` in `RepNode` or `RepArena`, and MUST NEVER reappear during splicing!
    let arena = Arc::new(RepArena::new());
    let tainted_raw = Bytes::from_static(
        br#"{
          "docId": "clean",
          "secretLeak": "TOP-SECRET",
          "primary": { "title": "P", "nestedSecret": 999 },
          "items": [ { "title": "UntaintedItem", "balance": "5" } ]
        }"#,
    );
    let tainted_multi = from_json_multirep(
        pool,
        doc_desc,
        tainted_raw,
        RedactionMode::None,
        &JsonDecodeOptions::new()
            .ignore_unknown_fields(true)
            .with_arena(Arc::clone(&arena)),
    )
    .unwrap();
    // Root and `primary` saw unknown keys -> omitted JsonRaw; clean `items[0]` kept JsonRaw!
    assert!(tainted_multi.get_rep(&RepId::JsonRaw).is_none());
    assert!(
        tainted_multi
            .get_subtree_rep(&FieldPath::fields(&[5]), &RepId::JsonRaw)
            .is_none()
    );
    assert!(
        tainted_multi
            .get_subtree_rep(
                &FieldPath::new(vec![PathStep::index(6, 0)]),
                &RepId::JsonRaw
            )
            .is_some()
    );
    let (reserialized, stats) = to_json_multirep(
        pool,
        doc_desc,
        &tainted_multi,
        &JsonEncodeOptions::new().reuse_mode(JsonReuseMode::CanonicalOrRaw),
    )
    .unwrap();
    let res_str = std::str::from_utf8(&reserialized).unwrap();
    assert!(!res_str.contains("secretLeak"));
    assert!(!res_str.contains("nestedSecret"));
    assert_eq!(stats.subtrees_reused, 1); // Only clean items[0]!
    // Strict `from_json` (without ignore_unknown_fields) succeeds on the output!
    from_json(pool, doc_desc, &reserialized, RedactionMode::None).unwrap();

    // F3: Fail-closed `ColdNode` / `RedactedStub` in WKT and `stdarc.json` encoders!
    let dummy_hash = TreeHash::sha256([0xAA; 32]);
    let stub = FieldValue::Stub(Stub::new(StubKind::Chunk, ColdRef::single(dummy_hash)));
    let cold_msg = FieldValue::Message(NodeRef::cold(dummy_hash));
    let cold_str = FieldValue::ColdString(ColdRef::single(dummy_hash));
    let cold_rep = FieldValue::ColdRepeated(protoarc_tree::ColdCollection::single(dummy_hash, 1));

    let wkt_cold_str = ProtoNode::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([(3, cold_str.clone())]),
        Vec::new(),
    );
    assert!(matches!(
        to_json(pool, val_desc, &wkt_cold_str),
        Err(JsonError::ColdNode { .. })
    ));
    let wkt_stub_val = ProtoNode::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([(5, stub.clone())]),
        Vec::new(),
    );
    assert!(matches!(
        to_json(pool, val_desc, &wkt_stub_val),
        Err(JsonError::RedactedStub { .. })
    ));
    let wkt_struct_cold_entry = ProtoNode::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([(
            1,
            FieldValue::Map(Arc::new(std::collections::BTreeMap::from([(
                MapKey::String("k".into()),
                cold_msg.clone(),
            )]))),
        )]),
        Vec::new(),
    );
    assert!(matches!(
        to_json(pool, struct_desc, &wkt_struct_cold_entry),
        Err(JsonError::ColdNode { .. })
    ));
    let wkt_list_cold = ProtoNode::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([(1, cold_rep.clone())]),
        Vec::new(),
    );
    assert!(matches!(
        to_json(pool, list_desc, &wkt_list_cold),
        Err(JsonError::ColdNode { .. })
    ));
    let jcrep_cold_str = ProtoNode::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([(json_crep_field::STRING, cold_str)]),
        Vec::new(),
    );
    assert!(matches!(
        to_json_value_crep(&jcrep_cold_str),
        Err(JsonError::ColdNode { .. })
    ));
    let jcrep_cold_arr_elems = ProtoNode::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([(
            json_crep_field::ARRAY,
            FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(
                RedactionMode::None,
                std::collections::BTreeMap::from([(json_crep_field::ARRAY_ELEMENTS, cold_rep)]),
                Vec::new(),
            )))),
        )]),
        Vec::new(),
    );
    assert!(matches!(
        to_json_value_crep(&jcrep_cold_arr_elems),
        Err(JsonError::ColdNode { .. })
    ));
    let jcrep_stub_obj = ProtoNode::new(
        RedactionMode::None,
        std::collections::BTreeMap::from([(json_crep_field::OBJECT, stub)]),
        Vec::new(),
    );
    assert!(matches!(
        to_json_value_crep(&jcrep_stub_obj),
        Err(JsonError::RedactedStub { .. })
    ));

    // F4: Strict ProtoJSON scalar/float/WKT rejections!
    for bad in [
        br#"{"ratio":"inf"}"#.as_slice(),
        br#"{"ratio":"-inf"}"#,
        br#"{"ratio":"nan"}"#,
        br#"{"ratio":"+Infinity"}"#,
        br#"{"ratio":"1e40"}"#,
        br#"{"score":"1e400"}"#,
        br#"{"count32":"+42"}"#,
        br#"{"count32":"01"}"#,
        br#"{"count32":"1."}"#,
        br#"{"count32":".0"}"#,
        br#"{"ucount32":"+1"}"#,
        br#"{"revision":"007"}"#,
        br#"{"primary":{"balance":"007"}}"#,
        br#"{"metadata":{"ovf":1e400}}"#,
    ] {
        assert!(
            from_json(pool, doc_desc, bad, RedactionMode::None).is_err(),
            "expected strict rejection for `{}`",
            String::from_utf8_lossy(bad)
        );
    }

    // F5a: Whole-field cached rep invalidated on nested `steps.len() > 1` edit (`items[0].title`).
    let list_raw = Bytes::from_static(br#"{"docId":"x","items":[{"title":"A"}]}"#);
    let with_whole_field = from_json_multirep(
        pool,
        doc_desc,
        list_raw,
        RedactionMode::None,
        &JsonDecodeOptions::new(),
    )
    .unwrap()
    .attach_subtree_rep(
        &FieldPath::fields(&[6]),
        RepId::Custom("whole-items".into()),
        Bytes::from_static(b"cached-list"),
    )
    .unwrap();
    let edited_nested = with_whole_field
        .fork_multirep(&FieldDiff::new(vec![FieldEdit {
            path: FieldPath::new(vec![PathStep::index(6, 0), PathStep::field(1)]),
            op: EditOp::Set(FieldValue::String(Arc::from("B"))),
        }]))
        .unwrap();
    assert!(
        edited_nested
            .get_subtree_rep(
                &FieldPath::fields(&[6]),
                &RepId::Custom("whole-items".into())
            )
            .is_none()
    );

    // F5b: `try_link` / `link_if_absent` refuse un-interned MrepId (no dangling edges!).
    let a = RepArena::new();
    let fake_mrep = MrepId::id_for_payload(RepId::JsonRaw, b"never-interned");
    let fake_crep = CrepId::opaque_bytes(dummy_hash);
    assert!(matches!(
        a.try_link(fake_crep.clone(), fake_mrep.clone()),
        Err(RepError::UninternedMrep(_))
    ));
    assert!(!a.link_if_absent(fake_crep, fake_mrep));
    assert_eq!(a.stats().links, 0);

    // F5c: Tampering with a stored `PARM` block (or returning missing/bad-magic bytes from an
    // untrusted snapshot) causes BOTH `load_from_snapshot` AND `SnapshotRepIndex::bytes_for_mrep`
    // to fail closed!
    struct TamperingSnapshot<S> {
        inner: S,
        target: TreeHash,
        replacement: Option<Bytes>,
    }
    impl<S: BlockReader> BlockReader for TamperingSnapshot<S> {
        fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
            if *hash == self.target {
                return Ok(self.replacement.clone());
            }
            self.inner.get(hash)
        }
    }
    impl<S: SnapshotView> SnapshotView for TamperingSnapshot<S> {
        fn snapshot_id(&self) -> SnapshotId {
            self.inner.snapshot_id()
        }
        fn get_manifest(&self, name: &str) -> Result<Option<PublishedManifest>, StoreError> {
            self.inner.get_manifest(name)
        }
        fn list_manifests(
            &self,
            prefix: &str,
        ) -> Result<Vec<(String, PublishedManifest)>, StoreError> {
            self.inner.list_manifests(prefix)
        }
    }

    let prov = MemProvider::new();
    let mrep_ok = a.attach(
        CrepId::opaque_bytes(dummy_hash),
        RepId::JsonRaw,
        Bytes::from_static(b"{\"ok\":true}"),
    );
    let _ = a
        .commit_to_provider(&prov, "rep/corrupt-test", SyncMode::Synced)
        .unwrap();
    let good_snap = prov.snapshot().unwrap();

    // 1. Corrupt digest (valid PARM magic, tampered payload) -> refused!
    let bad_digest_snap = TamperingSnapshot {
        inner: good_snap,
        target: mrep_ok.block_hash,
        replacement: Some(Bytes::from_static(b"PARM{\"tampered\":1}")),
    };
    assert!(RepArena::load_from_snapshot(&bad_digest_snap, "rep/corrupt-test").is_err());
    let cold_idx = SnapshotRepIndex::open(&bad_digest_snap, "rep/corrupt-test").unwrap();
    assert!(cold_idx.bytes_for_mrep(&mrep_ok).is_err());

    // 2. Corrupt magic header -> refused!
    let bad_magic_snap = TamperingSnapshot {
        inner: prov.snapshot().unwrap(),
        target: mrep_ok.block_hash,
        replacement: Some(Bytes::from_static(b"NOPE{\"ok\":true}")),
    };
    assert!(RepArena::load_from_snapshot(&bad_magic_snap, "rep/corrupt-test").is_err());
    let cold_idx2 = SnapshotRepIndex::open(&bad_magic_snap, "rep/corrupt-test").unwrap();
    assert!(cold_idx2.bytes_for_mrep(&mrep_ok).is_err());

    // 3. Missing referenced mrep block -> load_from_snapshot fails closed!
    let missing_snap = TamperingSnapshot {
        inner: prov.snapshot().unwrap(),
        target: mrep_ok.block_hash,
        replacement: None,
    };
    assert!(RepArena::load_from_snapshot(&missing_snap, "rep/corrupt-test").is_err());
}

/// Review 2 S1 & S2: Mask-aware JSON Schema (`ProjectionMask`, `required_fields`, `inline_refs`),
/// `SourceComments` for `service`/`method`/`enum`, and standard ProtoJSON WKTs (`Timestamp`,
/// `Duration`, `Empty`, `FieldMask`, wrappers, `Any`).
#[test]
fn review2_s1_s2_wkts_mask_aware_schema_and_service_comments() {
    let (fds, pool) = compile_test_fds();

    // S2a: Standard ProtoJSON WKTs round-trip + CanonicalScheme wire parity!
    let wkt_desc = pool.message_by_name("test.jsonrep.WktEnvelope").unwrap();
    let wkt_json = br#"{
      "createdAt": "2026-12-26T17:30:45.123456Z",
      "timeout": "-12.500s",
      "empty": {},
      "updateMask": "docId,primary.title",
      "optCount": "9007199254740993",
      "optNote": "hello",
      "optFlag": true,
      "optBlob": "AQID",
      "detail": {
        "@type": "type.googleapis.com/test.jsonrep.Item",
        "title": "Packed",
        "balance": "77"
      },
      "wktDetail": {
        "@type": "type.googleapis.com/google.protobuf.Timestamp",
        "value": "2025-01-01T00:00:00Z"
      }
    }"#;
    let wkt_arc = from_json(pool, wkt_desc, wkt_json, RedactionMode::None).unwrap();
    let wire = to_wire_with_scheme(&CanonicalScheme, pool, wkt_desc, &wkt_arc).unwrap();
    let from_w = from_wire(pool, wkt_desc, &wire, RedactionMode::None).unwrap();
    assert_eq!(wkt_arc.tree_hash(), from_w.tree_hash());

    let encoded = to_json(pool, wkt_desc, wkt_arc.root()).unwrap();
    let encoded_str = std::str::from_utf8(&encoded).unwrap();
    assert!(encoded_str.contains(r#""createdAt":"2026-12-26T17:30:45.123456Z""#));
    assert!(encoded_str.contains(r#""timeout":"-12.500s""#));
    assert!(encoded_str.contains(r#""empty":{}"#));
    assert!(encoded_str.contains(r#""updateMask":"docId,primary.title""#));
    assert!(encoded_str.contains(r#""optCount":"9007199254740993""#));
    assert!(encoded_str.contains(r#""@type":"type.googleapis.com/test.jsonrep.Item""#));
    assert!(encoded_str.contains(r#""title":"Packed""#));
    assert!(encoded_str.contains(
        r#""@type":"type.googleapis.com/google.protobuf.Timestamp","value":"2025-01-01T00:00:00Z""#
    ));
    let reparsed = from_json(pool, wkt_desc, &encoded, RedactionMode::None).unwrap();
    assert_eq!(reparsed.tree_hash(), wkt_arc.tree_hash());

    // Timezone offset normalization on Timestamp: `2026-01-01T02:00:00+02:00` == `2026-01-01T00:00:00Z`!
    let ts_desc = pool.message_by_name("google.protobuf.Timestamp").unwrap();
    let ts_tz = from_json(
        pool,
        ts_desc,
        br#""2026-01-01T02:00:00+02:00""#,
        RedactionMode::None,
    )
    .unwrap();
    let ts_utc = from_json(
        pool,
        ts_desc,
        br#""2026-01-01T00:00:00Z""#,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(ts_tz.tree_hash(), ts_utc.tree_hash());

    // S2b: `SourceComments` extracts `service`, `method`, `enum`, and `enum_value` comments!
    let comments = SourceComments::from_fds_bytes(fds).unwrap();
    assert_eq!(
        comments.service_comment("test.jsonrep.LedgerService"),
        Some("Service exercising RPC and method source comment extraction.")
    );
    assert_eq!(
        comments.method_comment("test.jsonrep.LedgerService", "GetDocument"),
        Some("Fetch a document snapshot.")
    );
    assert_eq!(
        comments.enum_comment("test.jsonrep.Status"),
        Some("Operational status of a ledger item.")
    );
    assert_eq!(
        comments.enum_value_comment("test.jsonrep.Status", 1),
        Some("Item is active.")
    );

    // S1: `ProjectionMask`-filtered schema + `require_field` + `inline_refs` + WKT schemas!
    let doc_desc = pool.message_by_name("test.jsonrep.Document").unwrap();
    let mask = ProjectionMask::new()
        .include(1) // doc_id
        .include_nested(5, ProjectionMask::new().include(1)); // primary.title only (hides balance/payload/status)
    let masked_schema = message_to_json_schema_with_comments(
        pool,
        doc_desc,
        &comments,
        &JsonSchemaOptions::new()
            .with_projection_mask(mask)
            .require_field("doc_id")
            .inline_refs(true),
    )
    .unwrap();
    let props = masked_schema
        .get("properties")
        .unwrap()
        .as_object()
        .unwrap();
    assert_eq!(props.len(), 2);
    assert!(props.contains_key("docId"));
    assert!(props.contains_key("primary"));
    assert!(!props.contains_key("revision"));
    assert!(!props.contains_key("url"));
    // Nested `primary` is projected inline to ONLY `title`!
    let primary_props = props["primary"]
        .get("properties")
        .unwrap()
        .as_object()
        .unwrap();
    assert_eq!(primary_props.len(), 1);
    assert!(primary_props.contains_key("title"));
    assert!(!primary_props.contains_key("balance"));
    // Explicit `require_field("doc_id")` emitted `"docId"` in `required`.
    assert_eq!(
        masked_schema.get("required").and_then(|v| v.as_array()),
        Some(vec![protoarc_wire::JsonValue::String("docId".into())].as_slice())
    );

    // WKT JSON Schema checks!
    let wkt_schema = message_to_json_schema_with_fds(
        pool,
        fds,
        wkt_desc,
        &JsonSchemaOptions::new().inline_refs(true),
    )
    .unwrap();
    let wprops = wkt_schema.get("properties").unwrap().as_object().unwrap();
    assert_eq!(
        wprops["createdAt"].get("format").and_then(|v| v.as_str()),
        Some("date-time")
    );
    assert_eq!(
        wprops["detail"].get("type").and_then(|v| v.as_str()),
        Some("object")
    );
    assert_eq!(
        wprops["optNote"].get("type").and_then(|v| v.as_str()),
        Some("string")
    );
}
