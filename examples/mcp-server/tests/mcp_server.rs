// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use protoarc::prelude::*;
use protoarc::wire_codec::json::parse_json_value;
use protoarc::{
    CommitReceipt, MemSnapshot, MemWriteTx, ProviderError, ReclaimOptions, ReclaimReport,
    StoreError, VerifyReport,
};
use protoarc_mcp_server_example::McpServer;

#[test]
fn pure_protoarc_mcp_server_end_to_end_session() {
    let mut server = McpServer::new_in_memory().with_authorized_planes(["public", "confidential"]);

    let raw_doc1_args = r#"{"id":"doc-1","title":"Launch Plan","body":"Ship 0.9.2","tags":["release","json"],"confidentialMemo":"SECRET-INTERNAL-NOTE"}"#;
    let put1_line = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"put_record","arguments":{raw_doc1_args}}}}}"#
    );

    let session_input = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test-client","version":"1.0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"resources/subscribe","params":{"uri":"protoarc://records/doc-1"}}"#,
        &put1_line,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"put_record","arguments":{"id":"doc-2","title":"Architecture","body":"MultiRep + stdarc","tags":["arch"]}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"preview_patch","arguments":{"id":"doc-1","title":"Launch Plan v2"}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_record","arguments":{"id":"doc-1","plane":"public","includeProof":true}}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"read_record","arguments":{"id":"doc-1","plane":"confidential","includeProof":false}}}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"resources/list"}"#,
        r#"{"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"protoarc://records/doc-1"}}"#,
    ]
    .join("\n");

    let mut out_buf = Vec::new();
    server
        .serve(Cursor::new(session_input.as_bytes()), &mut out_buf)
        .unwrap();

    let lines: Vec<JsonValue> = String::from_utf8(out_buf)
        .unwrap()
        .lines()
        .map(|l| parse_json_value(l.as_bytes()).unwrap())
        .collect();

    // 1. Initialize response (id=1). Note notifications/initialized emits 0 lines.
    assert_eq!(
        lines[0].get("id").and_then(JsonValue::as_number_str),
        Some("1")
    );
    assert_eq!(
        lines[0]
            .get("result")
            .unwrap()
            .get("serverInfo")
            .unwrap()
            .get("name")
            .and_then(JsonValue::as_str),
        Some("protoarc-mcp-server")
    );

    // 2. tools/list response (id=2): 5 tools auto-generated from mcp_notes.proto with .proto docs!
    let tools = lines[1]
        .get("result")
        .unwrap()
        .get("tools")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(tools.len(), 5);
    assert_eq!(
        tools[0].get("name").and_then(JsonValue::as_str),
        Some("put_record")
    );
    assert!(
        tools[0]
            .get("description")
            .and_then(JsonValue::as_str)
            .unwrap()
            .contains("verifiable ProtoArc Cut")
    );
    let put_schema = tools[0].get("inputSchema").unwrap();
    let put_props = put_schema.get("properties").unwrap().as_object().unwrap();
    assert!(put_props.contains_key("confidentialMemo"));
    assert_eq!(
        put_schema.get("required").and_then(JsonValue::as_array),
        Some(vec![JsonValue::String("id".into())].as_slice())
    );

    // 3. resources/subscribe response (id=3)
    assert_eq!(
        lines[2].get("id").and_then(JsonValue::as_number_str),
        Some("3")
    );

    // 4. put_record(doc-1) emitted a WatchSet notification BEFORE the id=4 response!
    assert_eq!(
        lines[3].get("method").and_then(JsonValue::as_str),
        Some("notifications/resources/updated")
    );
    assert_eq!(
        lines[3]
            .get("params")
            .unwrap()
            .get("uri")
            .and_then(JsonValue::as_str),
        Some("protoarc://records/doc-1")
    );
    assert_eq!(
        lines[4].get("id").and_then(JsonValue::as_number_str),
        Some("4")
    );
    let put1 = lines[4]
        .get("result")
        .unwrap()
        .get("structuredContent")
        .unwrap();
    assert_eq!(
        put1.get("cut").and_then(JsonValue::as_number_str),
        Some("1")
    );
    assert_eq!(
        put1.get("notifiedWatchers")
            .and_then(JsonValue::as_number_str),
        Some("1")
    );
    let cut1_root = put1
        .get("rootHash")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();

    // 5. put_record(doc-2) did NOT notify doc-1 watcher!
    assert_eq!(
        lines[5].get("id").and_then(JsonValue::as_number_str),
        Some("5")
    );
    let put2 = lines[5]
        .get("result")
        .unwrap()
        .get("structuredContent")
        .unwrap();
    let cut2_root = put2
        .get("rootHash")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    assert_ne!(cut1_root, cut2_root);

    // 6. preview_patch: dry-run root differs, committed base root unchanged, untouched doc-2 reused!
    assert_eq!(
        lines[6].get("id").and_then(JsonValue::as_number_str),
        Some("6")
    );
    let preview = lines[6]
        .get("result")
        .unwrap()
        .get("structuredContent")
        .unwrap();
    assert_eq!(
        preview.get("baseRootHash").and_then(JsonValue::as_str),
        Some(cut2_root.as_str())
    );
    assert_ne!(
        preview.get("previewRootHash").and_then(JsonValue::as_str),
        Some(cut2_root.as_str())
    );
    assert_eq!(
        preview
            .get("subtreesReused")
            .and_then(JsonValue::as_number_str),
        Some("1")
    );

    // 7. read_record(plane="public", includeProof=true): confidentialMemo redacted via ProtoArc::select!
    assert_eq!(
        lines[7].get("id").and_then(JsonValue::as_number_str),
        Some("7")
    );
    let read_pub = lines[7]
        .get("result")
        .unwrap()
        .get("structuredContent")
        .unwrap();
    let pub_rec = read_pub.get("record").unwrap().as_object().unwrap();
    assert_eq!(pub_rec["title"].as_str(), Some("Launch Plan"));
    assert!(!pub_rec.contains_key("confidentialMemo"));
    let proof_b64 = read_pub
        .get("proofEnvelopeBase64")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_owned();
    assert!(!proof_b64.is_empty());

    // 8. read_record(plane="confidential"): sees confidentialMemo!
    assert_eq!(
        lines[8].get("id").and_then(JsonValue::as_number_str),
        Some("8")
    );
    let read_conf = lines[8]
        .get("result")
        .unwrap()
        .get("structuredContent")
        .unwrap();
    let conf_rec = read_conf.get("record").unwrap().as_object().unwrap();
    assert_eq!(
        conf_rec["confidentialMemo"].as_str(),
        Some("SECRET-INTERNAL-NOTE")
    );

    // 9. resources/list & resources/read (public plane redaction)
    assert_eq!(
        lines[9].get("id").and_then(JsonValue::as_number_str),
        Some("9")
    );
    assert_eq!(
        lines[9]
            .get("result")
            .unwrap()
            .get("resources")
            .and_then(JsonValue::as_array)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        lines[10].get("id").and_then(JsonValue::as_number_str),
        Some("10")
    );
    let res_text = lines[10]
        .get("result")
        .unwrap()
        .get("contents")
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .get("text")
        .and_then(JsonValue::as_str)
        .unwrap();
    assert!(!res_text.contains("SECRET-INTERNAL-NOTE"));

    // 10. Verify proof offline -> returns BOTH `provenValue` AND `provenPath`!
    let verify_req = format!(
        r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"verify_proof","arguments":{{"rootHash":"{cut2_root}","proofEnvelopeBase64":"{proof_b64}"}}}}}}"#
    );
    let verify_resp =
        parse_json_value(server.handle_json_line(verify_req.as_bytes())[0].as_bytes()).unwrap();
    let v_out = verify_resp
        .get("result")
        .unwrap()
        .get("structuredContent")
        .unwrap();
    assert_eq!(v_out.get("valid").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        v_out.get("provenValue").and_then(JsonValue::as_str),
        Some("Launch Plan")
    );
    assert_eq!(
        v_out.get("provenPath").and_then(JsonValue::as_str),
        Some(r#"#2["doc-1"].#2"#)
    );

    // Subscribe to doc-2 too, then rollback to Cut 1 -> notifies doc-2 (removed by rollback)!
    let sub2 = r#"{"jsonrpc":"2.0","id":12,"method":"resources/subscribe","params":{"uri":"protoarc://records/doc-2"}}"#;
    let _ = server.handle_json_line(sub2.as_bytes());
    let rb_req = r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"rollback_cut","arguments":{"targetCut":1}}}"#;
    let rb_msgs = server.handle_json_line(rb_req.as_bytes());
    assert_eq!(
        rb_msgs.len(),
        2,
        "expected rollback notification + response"
    );
    let rb_notif = parse_json_value(rb_msgs[0].as_bytes()).unwrap();
    assert_eq!(
        rb_notif.get("method").and_then(JsonValue::as_str),
        Some("notifications/resources/updated")
    );
    assert_eq!(
        rb_notif
            .get("params")
            .unwrap()
            .get("uri")
            .and_then(JsonValue::as_str),
        Some("protoarc://records/doc-2")
    );
    let rb_resp = parse_json_value(rb_msgs[1].as_bytes()).unwrap();
    let rb_out = rb_resp
        .get("result")
        .unwrap()
        .get("structuredContent")
        .unwrap();
    assert_eq!(
        rb_out.get("rootHash").and_then(JsonValue::as_str),
        Some(cut1_root.as_str())
    );

    // 11. Verify storage-backed bipartite RepIndex persisted caller's EXACT raw JSON slice!
    server.provider().verify(VerifyMode::FullScan).unwrap();
    let snap = server.provider().snapshot().unwrap();
    let cold_rep_index = SnapshotRepIndex::open(&snap, "rep/index").unwrap();
    let (mrep_id, _) = MrepId::from_payload(RepId::JsonRaw, raw_doc1_args.as_bytes());
    let linked_creps = cold_rep_index.creps_for_mrep(&mrep_id).unwrap();
    assert_eq!(linked_creps.len(), 2);
    assert!(linked_creps.iter().any(|c| c.kind == CrepKind::JsonValue));
    assert!(linked_creps.iter().any(|c| matches!(
        &c.kind,
        CrepKind::ProtoMessage { full_name, schema_digest: Some(_) }
            if full_name == "mcp.notes.v1.PutRecordInput"
    )));
}

#[test]
fn public_only_session_enforces_disclosure_boundary_on_schema_and_reads() {
    let mut server = McpServer::new_in_memory(); // Default: only `public` plane authorized!

    // `tools/list` hides `confidentialMemo` from public-only sessions via ProjectionMask!
    let list_resp = parse_json_value(
        server.handle_json_line(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)[0].as_bytes(),
    )
    .unwrap();
    let put_props = list_resp
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .get("inputSchema")
        .unwrap()
        .get("properties")
        .unwrap()
        .as_object()
        .unwrap();
    assert!(!put_props.contains_key("confidentialMemo"));

    // Create a record, then verify requesting `plane: "confidential"` is refused!
    let _ = server.handle_json_line(
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"put_record","arguments":{"id":"p1","title":"Public","body":"ok"}}}"#,
    );
    let err_resp = parse_json_value(
        server.handle_json_line(
            br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_record","arguments":{"id":"p1","plane":"confidential"}}}"#,
        )[0]
        .as_bytes(),
    )
    .unwrap();
    assert!(err_resp.get("error").is_some());
}

// ---------------------------------------------------------------------------
// Acceptance Criterion 3: Atomic Cut + RepIndex Failure & Reopen Recovery Test
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct FailingProvider {
    inner: Arc<MemProvider>,
    fail_commits: Arc<AtomicBool>,
}

struct FailingWriteTx<'a> {
    inner: MemWriteTx<'a>,
    fail_commits: Arc<AtomicBool>,
}

impl WriteTransaction for FailingWriteTx<'_> {
    fn put_block(&mut self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        self.inner.put_block(block)
    }

    fn publish_manifest(
        &mut self,
        name: &str,
        manifest: &PublishedManifest,
    ) -> Result<(), StoreError> {
        self.inner.publish_manifest(name, manifest)
    }

    fn cas_manifest(
        &mut self,
        name: &str,
        expected_generation: Option<u64>,
        manifest: &PublishedManifest,
    ) -> Result<bool, StoreError> {
        self.inner.cas_manifest(name, expected_generation, manifest)
    }

    fn delete_manifest(&mut self, name: &str) -> Result<(), StoreError> {
        self.inner.delete_manifest(name)
    }

    fn commit(self, sync: SyncMode) -> Result<CommitReceipt, StoreError> {
        if self.fail_commits.load(Ordering::SeqCst) {
            return Err(Box::new(ProviderError::CorruptManifestStore(
                "injected commit failure".into(),
            )));
        }
        self.inner.commit(sync)
    }
}

impl StorageProvider for FailingProvider {
    type Snapshot = MemSnapshot;
    type WriteTx<'a>
        = FailingWriteTx<'a>
    where
        Self: 'a;

    fn snapshot(&self) -> Result<Self::Snapshot, StoreError> {
        self.inner.snapshot()
    }

    fn begin_write(&self) -> Result<Self::WriteTx<'_>, StoreError> {
        Ok(FailingWriteTx {
            inner: self.inner.begin_write()?,
            fail_commits: Arc::clone(&self.fail_commits),
        })
    }

    fn reclaim_unreachable(&self, opts: ReclaimOptions) -> Result<ReclaimReport, StoreError> {
        self.inner.reclaim_unreachable(opts)
    }

    fn verify(&self, mode: VerifyMode) -> Result<VerifyReport, StoreError> {
        self.inner.verify(mode)
    }
}

#[test]
fn atomic_cut_and_rep_index_commit_rollback_on_failure_and_clean_reopen() {
    let fail_flag = Arc::new(AtomicBool::new(false));
    let provider = FailingProvider {
        inner: Arc::new(MemProvider::new()),
        fail_commits: Arc::clone(&fail_flag),
    };
    let mut server = McpServer::try_with_provider(provider.clone()).unwrap();

    // Subscribe to `doc-a` and commit Cut 1 cleanly.
    let _ = server.handle_json_line(
        br#"{"jsonrpc":"2.0","id":1,"method":"resources/subscribe","params":{"uri":"protoarc://records/doc-a"}}"#,
    );
    let ok_args = r#"{"id":"doc-a","title":"Committed","body":"v1"}"#;
    let put1_req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"put_record","arguments":{ok_args}}}}}"#
    );
    let msgs1 = server.handle_json_line(put1_req.as_bytes());
    assert_eq!(msgs1.len(), 2); // notification + response
    assert_eq!(server.current_cut(), 1);
    let cut1_root = server.current_root();
    let arena_links_before = server.arena().stats().links;
    let snap_before = server.provider().snapshot().unwrap();
    let cut_head_before = snap_before.get_manifest("cut/head").unwrap().unwrap();
    let rep_head_before = snap_before.get_manifest("rep/index").unwrap().unwrap();
    drop(snap_before);

    // Arm fault injection -> Cut 2 commit MUST fail atomically without advancing in-memory state,
    // without advancing durable manifests, without leaking RepArena links, and without emitting
    // WatchSet notifications!
    fail_flag.store(true, Ordering::SeqCst);
    let failed_args = r#"{"id":"doc-a","title":"ShouldNotCommit","body":"v2"}"#;
    let put2_req = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"put_record","arguments":{failed_args}}}}}"#
    );
    let msgs_fail = server.handle_json_line(put2_req.as_bytes());
    // ONLY the JSON-RPC error response, ZERO notifications!
    assert_eq!(msgs_fail.len(), 1);
    let err_json = parse_json_value(msgs_fail[0].as_bytes()).unwrap();
    assert!(err_json.get("error").is_some());

    // In-memory state, cut counter, arena links, and durable manifests are ALL unchanged!
    assert_eq!(server.current_cut(), 1);
    assert_eq!(server.current_root(), cut1_root);
    assert_eq!(server.arena().stats().links, arena_links_before);
    let snap_after_fail = server.provider().snapshot().unwrap();
    assert_eq!(
        snap_after_fail.get_manifest("cut/head").unwrap().unwrap(),
        cut_head_before
    );
    assert_eq!(
        snap_after_fail.get_manifest("rep/index").unwrap().unwrap(),
        rep_head_before
    );
    assert!(snap_after_fail.get_manifest("cut/2").unwrap().is_none());
    drop(snap_after_fail);

    // Disarm fault injection and retry -> Cut 2 succeeds atomically!
    fail_flag.store(false, Ordering::SeqCst);
    let msgs_retry = server.handle_json_line(put2_req.as_bytes());
    assert_eq!(msgs_retry.len(), 2); // notification + ok response
    assert_eq!(server.current_cut(), 2);
    let cut2_root = server.current_root();
    assert_ne!(cut2_root, cut1_root);
    drop(server);

    // Reopen a brand-new server from the SAME provider -> recovers BOTH Cut 2 AND RepIndex!
    provider.verify(VerifyMode::FullScan).unwrap();
    let reopened = McpServer::reopen(provider.clone()).unwrap();
    assert_eq!(reopened.current_cut(), 2);
    assert_eq!(reopened.current_root(), cut2_root);

    let (mrep1, _) = MrepId::from_payload(RepId::JsonRaw, ok_args.as_bytes());
    let (mrep2, _) = MrepId::from_payload(RepId::JsonRaw, failed_args.as_bytes());
    assert_eq!(reopened.arena().creps_for_mrep(&mrep1).len(), 2);
    assert_eq!(reopened.arena().creps_for_mrep(&mrep2).len(), 2);

    // Confirm serverInfo.version tracks Cargo package version (0.9.2) and `reopen` fails closed
    // via 0.9.2 `verify_closure` when a committed block in the Cut closure is missing or tampered.
    let mut reopened = reopened;
    let init_resp = parse_json_value(
        reopened.handle_json_line(
            br#"{"jsonrpc":"2.0","id":99,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        )[0]
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(
        init_resp
            .get("result")
            .unwrap()
            .get("serverInfo")
            .unwrap()
            .get("version")
            .and_then(JsonValue::as_str),
        Some(env!("CARGO_PKG_VERSION"))
    );

    // Tamper `cut/head` manifest to point to an opaque non-ProtoArc blob -> `reopen` MUST fail!
    drop(reopened);
    let bad_blob = b"not-a-protoarc-block";
    let bad_hash = Sha256Alg::new().hash_parts(&[bad_blob]);
    let mut tx = provider.begin_write().unwrap();
    tx.put_block(BorrowedBlock::new(bad_hash, bad_blob))
        .unwrap();
    tx.publish_manifest(
        "cut/head",
        &PublishedManifest::new(99, "mcp-cut/1", vec![bad_hash], b"bad".as_slice()),
    )
    .unwrap();
    tx.commit(SyncMode::Synced).unwrap();
    assert!(
        McpServer::reopen(provider).is_err(),
        "reopen must fail closed via verify_closure when cut/head points to non-ProtoArc bytes"
    );
}
