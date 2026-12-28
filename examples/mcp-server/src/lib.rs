// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-ProtoArc Model Context Protocol (MCP) server over newline-delimited JSON-RPC 2.0.
//!
//! Zero `serde_json`, zero `tokio`, zero hand-written JSON Schemas, and zero Qune dependency:
//! - Tool input schemas are generated directly from `mcp_notes.proto` (`--include_source_info`)
//!   via [`message_to_json_schema_with_comments`].
//! - Tool arguments parse strictly with [`from_json`] and are linked in a storage-backed
//!   bipartite [`RepArena`] under BOTH [`CrepKind::JsonValue`] (schemaless canonical JSON) and
//!   [`CrepKind::ProtoMessage`] (typed Protobuf message).
//! - Workspace state is a copy-on-write [`MultiRepArc`] backed by a [`StorageProvider`],
//!   supporting zero-write speculative dry-runs (`preview_patch`), durable Cut rollback
//!   (`rollback_cut`), [`UseClassSieve`] disclosure planes (`public` vs `confidential`),
//!   [`WatchSet`] resource subscriptions, and offline [`ProofEnvelope`] verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, Write};
use std::sync::Arc;

use buffa_descriptor::DescriptorPool;
use bytes::Bytes;
use protoarc::prelude::*;
use protoarc::rule::{ProofValue, decode_proof_envelope};
use protoarc::wire_codec::json::{
    decode_base64, encode_base64_into, encode_json_value, from_json_value_crep,
    json_object_member_span, parse_json_value, to_json_with_options,
};
use protoarc::wire_codec::json_schema::{SourceComments, message_to_json_schema_with_comments};
use protoarc::wire_codec::mask::field_kinds;
use protoarc::{
    ProjectionMask, ReaderAsBlockStore, RootedTree, UseClassSieve, WatchId, WatchSet,
    hydrate_region, provisional_chunk_config,
};

/// Compiled `FileDescriptorSet` for `proto/mcp_notes.proto` (including `.proto` doc comments).
pub const MCP_NOTES_FDS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mcp_notes.fds"));

const MSG_WORKSPACE_STATE: &str = "mcp.notes.v1.WorkspaceState";
const MSG_NOTE_RECORD: &str = "mcp.notes.v1.NoteRecord";
const MSG_PUT_INPUT: &str = "mcp.notes.v1.PutRecordInput";
const MSG_PUT_OUTPUT: &str = "mcp.notes.v1.PutRecordOutput";
const MSG_PREVIEW_INPUT: &str = "mcp.notes.v1.PreviewPatchInput";
const MSG_PREVIEW_OUTPUT: &str = "mcp.notes.v1.PreviewPatchOutput";
const MSG_READ_INPUT: &str = "mcp.notes.v1.ReadRecordInput";
const MSG_READ_OUTPUT: &str = "mcp.notes.v1.ReadRecordOutput";
const MSG_ROLLBACK_INPUT: &str = "mcp.notes.v1.RollbackCutInput";
const MSG_ROLLBACK_OUTPUT: &str = "mcp.notes.v1.RollbackCutOutput";
const MSG_VERIFY_INPUT: &str = "mcp.notes.v1.VerifyProofInput";
const MSG_VERIFY_OUTPUT: &str = "mcp.notes.v1.VerifyProofOutput";

type ArenaLinks = Vec<(CrepId, MrepId)>;

struct ToolSpec {
    name: &'static str,
    input_message: &'static str,
}

const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "put_record",
        input_message: MSG_PUT_INPUT,
    },
    ToolSpec {
        name: "preview_patch",
        input_message: MSG_PREVIEW_INPUT,
    },
    ToolSpec {
        name: "read_record",
        input_message: MSG_READ_INPUT,
    },
    ToolSpec {
        name: "rollback_cut",
        input_message: MSG_ROLLBACK_INPUT,
    },
    ToolSpec {
        name: "verify_proof",
        input_message: MSG_VERIFY_INPUT,
    },
];

/// Stateful pure-ProtoArc MCP server backed by a [`StorageProvider`], [`RepArena`], and [`WatchSet`].
pub struct McpServer<P: StorageProvider = MemProvider> {
    pool: Arc<DescriptorPool>,
    comments: SourceComments,
    provider: P,
    arena: Arc<RepArena>,
    state: MultiRepArc,
    cut: u64,
    sieve: UseClassSieve,
    authorized_planes: BTreeSet<String>,
    watches: WatchSet,
    uri_to_watch: HashMap<String, WatchId>,
    watch_to_uri: HashMap<WatchId, String>,
    next_watch_id: u64,
}

impl McpServer<MemProvider> {
    /// Construct a new in-memory pure-ProtoArc MCP server (authorized for `public` plane by
    /// default; grant additional planes via [`Self::with_authorized_planes`]).
    pub fn new_in_memory() -> Self {
        Self::with_provider(MemProvider::new())
    }
}

impl<P: StorageProvider> McpServer<P> {
    /// Construct an MCP server backed by any ProtoArc [`StorageProvider`], atomically committing
    /// initial Cut 0 and its representation index in one transaction.
    pub fn with_provider(provider: P) -> Self {
        Self::try_with_provider(provider).expect("initial Cut 0 commit must succeed")
    }

    /// Fallible constructor initializing Cut 0 and `rep/index` atomically in a single transaction.
    pub fn try_with_provider(provider: P) -> Result<Self, protoarc::StoreError> {
        let (pool, comments, sieve) = build_static_runtime();
        let arena = Arc::new(RepArena::new());
        let ws_kind = proto_crep_kind(&pool, MSG_WORKSPACE_STATE);
        let empty_arc = ProtoArc::empty(RedactionMode::None);
        let state = MultiRepArc::from_arc(empty_arc)
            .with_crep_kind(ws_kind)
            .with_arena(Arc::clone(&arena));

        let server = Self {
            pool,
            comments,
            provider,
            arena,
            state,
            cut: 0,
            sieve,
            authorized_planes: BTreeSet::from([String::from("public")]),
            watches: WatchSet::new(),
            uri_to_watch: HashMap::new(),
            watch_to_uri: HashMap::new(),
            next_watch_id: 1,
        };
        server.commit_candidate_cut(&server.state, 0)?;
        Ok(server)
    }

    /// Reopen an existing MCP server from `provider`, restoring both `cut/head` and `rep/index`
    /// from the same consistent [`SnapshotView`] without mutating durable state.
    pub fn reopen(provider: P) -> Result<Self, protoarc::StoreError> {
        let (pool, comments, sieve) = build_static_runtime();
        let snap = provider.snapshot()?;
        let head = snap.get_manifest("cut/head")?.ok_or_else(|| {
            Box::new(protoarc::ProviderError::CorruptManifestStore(
                "missing `cut/head` manifest".into(),
            )) as protoarc::StoreError
        })?;
        let root = *head.pinned_roots.first().ok_or_else(|| {
            Box::new(protoarc::ProviderError::CorruptManifestStore(
                "empty `cut/head` pinned_roots".into(),
            )) as protoarc::StoreError
        })?;

        let sha = Sha256Alg::new();
        // ProtoArc 0.9.2 one-call fail-closed structural DAG closure check before hydrating.
        verify_closure(
            [(root, ExpectedBlockKind::Message)],
            Some(RedactionMode::None),
            |h| snap.get(h),
        )?;
        let store = ReaderAsBlockStore(&snap);
        let cold = ProtoArc::from_cold_with_alg_and_config(
            root,
            &sha,
            &store,
            &DecodeOptions::untrusted(),
            provisional_chunk_config(),
            RedactionMode::None,
        )
        .map_err(|e| -> protoarc::StoreError { Box::new(e) })?;
        let hot = hydrate_region(&cold, &RegionMask::all(), &store)
            .map_err(|e| -> protoarc::StoreError { Box::new(e) })?;

        let arena = Arc::new(RepArena::load_from_snapshot(&snap, "rep/index")?);
        drop(snap);

        let ws_kind = proto_crep_kind(&pool, MSG_WORKSPACE_STATE);
        let state = MultiRepArc::from_arc(hot)
            .with_crep_kind(ws_kind)
            .with_arena(Arc::clone(&arena));

        Ok(Self {
            pool,
            comments,
            provider,
            arena,
            state,
            cut: head.generation,
            sieve,
            authorized_planes: BTreeSet::from([String::from("public")]),
            watches: WatchSet::new(),
            uri_to_watch: HashMap::new(),
            watch_to_uri: HashMap::new(),
            next_watch_id: 1,
        })
    }

    /// Configure the disclosure planes authorized for this server session (server-side boundary).
    /// Callers cannot request a plane outside this set, and `tools/list` schemas hide fields
    /// excluded from the session's authorized mask.
    #[must_use]
    pub fn with_authorized_planes<I, S>(mut self, planes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.authorized_planes = planes.into_iter().map(Into::into).collect();
        self
    }

    pub fn provider(&self) -> &P {
        &self.provider
    }

    pub fn arena(&self) -> &Arc<RepArena> {
        &self.arena
    }

    pub fn current_cut(&self) -> u64 {
        self.cut
    }

    pub fn current_root(&self) -> TreeHash {
        self.state
            .try_tree_hash()
            .expect("hot workspace state must hash")
    }

    /// Run a newline-delimited JSON-RPC 2.0 MCP loop reading from `reader` and writing responses
    /// and resource notifications to `writer`.
    pub fn serve<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> std::io::Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let messages = self.handle_json_line(trimmed.as_bytes());
            for msg in messages {
                writer.write_all(msg.as_bytes())?;
                writer.write_all(b"\n")?;
            }
            writer.flush()?;
        }
        Ok(())
    }

    /// Process one JSON-RPC 2.0 request line, returning zero or more outgoing JSON-RPC messages
    /// (resource-updated notifications followed by the response, if the request carried an `id`).
    pub fn handle_json_line(&mut self, line: &[u8]) -> Vec<String> {
        let req = match parse_json_value(line) {
            Ok(v) => v,
            Err(e) => {
                return vec![encode_json_value(&jsonrpc_error(
                    JsonValue::Null,
                    -32700,
                    &format!("parse error: {e}"),
                ))];
            }
        };

        if req.as_object().is_none() {
            return vec![encode_json_value(&jsonrpc_error(
                JsonValue::Null,
                -32600,
                "JSON-RPC request must be an object",
            ))];
        }
        let id = req.get("id").cloned();
        let Some(method) = req.get("method").and_then(JsonValue::as_str) else {
            return vec![encode_json_value(&jsonrpc_error(
                id.unwrap_or(JsonValue::Null),
                -32600,
                "missing `method` field",
            ))];
        };
        let params = req
            .get("params")
            .cloned()
            .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));

        // Notifications carry no `id` and expect no JSON-RPC response.
        if id.is_none() {
            return Vec::new();
        }
        let req_id = id.unwrap();

        let mut outgoing = Vec::new();
        let outcome = match method {
            "initialize" => Ok(self.handle_initialize()),
            "ping" => Ok(JsonValue::Object(BTreeMap::new())),
            "tools/list" => Ok(self.handle_tools_list()),
            "tools/call" => self.handle_tools_call(line, &params, &mut outgoing),
            "resources/list" => Ok(self.handle_resources_list()),
            "resources/read" => self.handle_resources_read(&params),
            "resources/subscribe" => self.handle_resources_subscribe(&params),
            "resources/unsubscribe" => self.handle_resources_unsubscribe(&params),
            other => Err((-32601, format!("method not found: {other}"))),
        };

        let response = match outcome {
            Ok(result) => jsonrpc_ok(req_id, result),
            Err((code, msg)) => jsonrpc_error(req_id, code, &msg),
        };
        outgoing.push(encode_json_value(&response));
        outgoing
    }

    fn handle_initialize(&self) -> JsonValue {
        let mut tools_cap = BTreeMap::new();
        tools_cap.insert("listChanged".into(), JsonValue::Bool(false));

        let mut res_cap = BTreeMap::new();
        res_cap.insert("subscribe".into(), JsonValue::Bool(true));
        res_cap.insert("listChanged".into(), JsonValue::Bool(false));

        let mut caps = BTreeMap::new();
        caps.insert("tools".into(), JsonValue::Object(tools_cap));
        caps.insert("resources".into(), JsonValue::Object(res_cap));

        let mut info = BTreeMap::new();
        info.insert(
            "name".into(),
            JsonValue::String("protoarc-mcp-server".into()),
        );
        info.insert(
            "version".into(),
            JsonValue::String(env!("CARGO_PKG_VERSION").into()),
        );

        let mut res = BTreeMap::new();
        res.insert(
            "protocolVersion".into(),
            JsonValue::String("2024-11-05".into()),
        );
        res.insert("capabilities".into(), JsonValue::Object(caps));
        res.insert("serverInfo".into(), JsonValue::Object(info));
        JsonValue::Object(res)
    }

    /// Generate `tools/list` directly from compiled `.proto` descriptors and doc comments,
    /// applying the session's authorized [`ProjectionMask`] to `put_record` so withheld fields
    /// (such as `confidentialMemo`) are hidden from unauthorized sessions.
    fn handle_tools_list(&self) -> JsonValue {
        let auth_planes: Vec<&str> = self.authorized_planes.iter().map(String::as_str).collect();
        let session_note_mask = self.sieve.mask_for_classes(&auth_planes).ok();

        let mut tools = Vec::with_capacity(TOOLS.len());
        for spec in TOOLS {
            let desc = self
                .pool
                .message_by_name(spec.input_message)
                .expect("tool input message must exist in descriptor pool");
            let mut schema_opts = JsonSchemaOptions::new()
                .include_meta_schema(false)
                .allow_int64_strings(true);
            if spec.input_message == MSG_PUT_INPUT {
                schema_opts = schema_opts.require_field("id");
                if let Some(ref mask) = session_note_mask {
                    schema_opts = schema_opts.with_projection_mask(mask.clone());
                }
            }
            let input_schema = message_to_json_schema_with_comments(
                &self.pool,
                desc,
                &self.comments,
                &schema_opts,
            )
            .expect("JSON Schema generation must succeed");
            let description = self
                .comments
                .message_comment(spec.input_message)
                .unwrap_or(spec.name);

            let mut entry = BTreeMap::new();
            entry.insert("name".into(), JsonValue::String(spec.name.into()));
            entry.insert("description".into(), JsonValue::String(description.into()));
            entry.insert("inputSchema".into(), input_schema);
            tools.push(JsonValue::Object(entry));
        }
        let mut out = BTreeMap::new();
        out.insert("tools".into(), JsonValue::Array(tools));
        JsonValue::Object(out)
    }

    fn handle_tools_call(
        &mut self,
        raw_request_line: &[u8],
        params: &JsonValue,
        notifications: &mut Vec<String>,
    ) -> Result<JsonValue, (i32, String)> {
        let Some(name) = params.get("name").and_then(JsonValue::as_str) else {
            return Err((-32602, "tools/call requires `name`".into()));
        };
        // Slice the caller's exact raw JSON `arguments` bytes verbatim from the incoming request
        // line so `RepId::JsonRaw` preserves original key order and whitespace without re-encoding.
        let args_json_bytes =
            match json_object_member_span(raw_request_line, &["params", "arguments"]) {
                Some(span) => Bytes::copy_from_slice(&raw_request_line[span]),
                None => Bytes::from_static(b"{}"),
            };

        let (out_msg_name, out_node) = match name {
            "put_record" => {
                let (input, new_links) =
                    self.decode_and_link_tool_input(MSG_PUT_INPUT, &args_json_bytes)?;
                match self.tool_put_record(&input, notifications) {
                    Ok(out) => (MSG_PUT_OUTPUT, out),
                    Err(e) => {
                        self.rollback_arena_links(&new_links);
                        return Err(e);
                    }
                }
            }
            "preview_patch" => {
                let (input, _) =
                    self.decode_and_link_tool_input(MSG_PREVIEW_INPUT, &args_json_bytes)?;
                (MSG_PREVIEW_OUTPUT, self.tool_preview_patch(&input)?)
            }
            "read_record" => {
                let (input, _) =
                    self.decode_and_link_tool_input(MSG_READ_INPUT, &args_json_bytes)?;
                (MSG_READ_OUTPUT, self.tool_read_record(&input)?)
            }
            "rollback_cut" => {
                let (input, new_links) =
                    self.decode_and_link_tool_input(MSG_ROLLBACK_INPUT, &args_json_bytes)?;
                match self.tool_rollback_cut(&input, notifications) {
                    Ok(out) => (MSG_ROLLBACK_OUTPUT, out),
                    Err(e) => {
                        self.rollback_arena_links(&new_links);
                        return Err(e);
                    }
                }
            }
            "verify_proof" => {
                let (input, _) =
                    self.decode_and_link_tool_input(MSG_VERIFY_INPUT, &args_json_bytes)?;
                (MSG_VERIFY_OUTPUT, self.tool_verify_proof(&input)?)
            }
            _ => return Err((-32602, format!("unknown tool `{name}`"))),
        };

        let out_desc = self
            .pool
            .message_by_name(out_msg_name)
            .ok_or_else(|| (-32603, format!("missing descriptor {out_msg_name}")))?;
        let encode_opts = JsonEncodeOptions::new().emit_int64_as_strings(false);
        let out_bytes = to_json_with_options(&self.pool, out_desc, &out_node, &encode_opts)
            .map_err(|e| (-32603, format!("failed to encode tool output: {e}")))?;
        let out_text = String::from_utf8(out_bytes)
            .map_err(|e| (-32603, format!("invalid utf8 output: {e}")))?;
        let structured = parse_json_value(out_text.as_bytes())
            .map_err(|e| (-32603, format!("reparse structured content: {e}")))?;

        let mut text_block = BTreeMap::new();
        text_block.insert("type".into(), JsonValue::String("text".into()));
        text_block.insert("text".into(), JsonValue::String(out_text));

        let mut result = BTreeMap::new();
        result.insert(
            "content".into(),
            JsonValue::Array(vec![JsonValue::Object(text_block)]),
        );
        result.insert("structuredContent".into(), structured);
        result.insert("isError".into(), JsonValue::Bool(false));
        Ok(JsonValue::Object(result))
    }

    /// Decode tool JSON arguments against `msg_name` AND explicitly link the realized `JsonRaw`
    /// buffer in the server's bipartite [`RepArena`] to BOTH its schemaless [`CrepKind::JsonValue`]
    /// and its schema-fingerprinted typed [`CrepKind::ProtoMessage`].
    ///
    /// Returns the newly inserted `(CrepId, MrepId)` links so mutating tool calls can roll them
    /// back cleanly if durable commit fails.
    fn decode_and_link_tool_input(
        &self,
        msg_name: &str,
        raw_json: &Bytes,
    ) -> Result<(ProtoNode, ArenaLinks), (i32, String)> {
        let desc = self
            .pool
            .message_by_name(msg_name)
            .ok_or_else(|| (-32603, format!("missing descriptor {msg_name}")))?;
        let typed_arc = from_json(&self.pool, desc, raw_json, RedactionMode::None)
            .map_err(|e| (-32602, format!("invalid tool arguments: {e}")))?;
        let untyped_arc = from_json_value_crep(raw_json, RedactionMode::None)
            .map_err(|e| (-32602, format!("invalid JSON value: {e}")))?;

        let mrep = self.arena.intern_mrep(RepId::JsonRaw, raw_json.clone());
        let mut inserted = Vec::with_capacity(2);
        let untyped_crep = CrepId::json_value(untyped_arc.tree_hash());
        if self
            .arena
            .link_if_absent(untyped_crep.clone(), mrep.clone())
        {
            inserted.push((untyped_crep, mrep.clone()));
        }
        let fp = schema_fingerprint(&self.pool, desc);
        let typed_crep = CrepId::proto_message_with_schema(msg_name, fp, typed_arc.tree_hash());
        if self.arena.link_if_absent(typed_crep.clone(), mrep.clone()) {
            inserted.push((typed_crep, mrep));
        }

        Ok((typed_arc.root().as_ref().clone(), inserted))
    }

    fn rollback_arena_links(&self, links: &[(CrepId, MrepId)]) {
        for (crep, mrep) in links {
            self.arena.unlink(crep, mrep);
        }
    }

    fn tool_put_record(
        &mut self,
        input: &ProtoNode,
        notifications: &mut Vec<String>,
    ) -> Result<ProtoNode, (i32, String)> {
        let id = get_string(input, 1)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| (-32602, "`id` must be a non-empty string".into()))?;

        // Build `NoteRecord` ProtoNode directly from input fields 1..=5 (same numbers!).
        let mut rec_fields = BTreeMap::new();
        for fnum in 1..=5u32 {
            if let Some(fv) = input.fields().get(&fnum) {
                rec_fields.insert(fnum, fv.clone());
            }
        }
        let rec_node = ProtoNode::new(RedactionMode::None, rec_fields, Vec::new());

        let next_rev = self.cut + 1;
        let rec_path = FieldPath::new(vec![PathStep::key(2, MapKey::String(id.to_owned()))]);
        let diff = FieldDiff::new(vec![
            FieldEdit {
                path: FieldPath::fields(&[1]),
                op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(next_rev))),
            },
            FieldEdit {
                path: rec_path.clone(),
                op: EditOp::Set(FieldValue::Message(NodeRef::Hot(Arc::new(
                    rec_node.clone(),
                )))),
            },
        ]);

        // COW fork state + stage canonical ProtoJSON mrep for the updated record subtree!
        let rec_desc = self.pool.message_by_name(MSG_NOTE_RECORD).unwrap();
        let rec_fp = schema_fingerprint(&self.pool, rec_desc);
        let rec_kind = CrepKind::proto_message_with_schema(MSG_NOTE_RECORD, rec_fp);
        let rec_rep = RepId::ProtoJson(JsonRepParams::default());
        let rec_json = Bytes::from(
            to_json(&self.pool, rec_desc, &rec_node)
                .map_err(|e| (-32603, format!("encode record json: {e}")))?,
        );
        let rec_crep = CrepId::new(
            rec_kind.clone(),
            rec_node
                .try_tree_hash()
                .map_err(|e| (-32603, format!("hash record failed: {e}")))?,
        );
        let rec_mrep = self.arena.intern_mrep(rec_rep.clone(), rec_json.clone());
        let linked_rec = self
            .arena
            .link_if_absent(rec_crep.clone(), rec_mrep.clone());

        let forked = self
            .state
            .fork_multirep(&diff)
            .and_then(|f| f.attach_subtree_rep_with_kind(&rec_path, rec_kind, rec_rep, rec_json))
            .map_err(|e| {
                if linked_rec {
                    self.arena.unlink(&rec_crep, &rec_mrep);
                }
                (-32603, format!("fork/attach rep failed: {e}"))
            })?;

        // Persist Cut + RepIndex atomically in ONE transaction BEFORE mutating in-memory state or
        // emitting WatchSet notifications!
        if let Err(e) = self.commit_candidate_cut(&forked, next_rev) {
            if linked_rec {
                self.arena.unlink(&rec_crep, &rec_mrep);
            }
            return Err((-32603, format!("commit failed: {e}")));
        }

        // Durable commit succeeded: now advance in-memory state and emit resource notifications.
        self.state = forked;
        self.cut = next_rev;

        let matched_ids = self.watches.match_diff(&diff);
        for wid in &matched_ids {
            if let Some(uri) = self.watch_to_uri.get(wid) {
                let mut p = BTreeMap::new();
                p.insert("uri".into(), JsonValue::String(uri.clone()));
                let mut notif = BTreeMap::new();
                notif.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
                notif.insert(
                    "method".into(),
                    JsonValue::String("notifications/resources/updated".into()),
                );
                notif.insert("params".into(), JsonValue::Object(p));
                notifications.push(encode_json_value(&JsonValue::Object(notif)));
            }
        }

        let root_hex = hex_encode(self.current_root().as_bytes());
        Ok(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::Scalar(Scalar::Uint64(self.cut))),
                (2, FieldValue::String(Arc::from(root_hex))),
                (
                    3,
                    FieldValue::Scalar(Scalar::Uint32(matched_ids.len() as u32)),
                ),
            ]),
            Vec::new(),
        ))
    }

    fn tool_preview_patch(&self, input: &ProtoNode) -> Result<ProtoNode, (i32, String)> {
        let id = get_string(input, 1)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| (-32602, "`id` must be a non-empty string".into()))?;
        let mut edits = Vec::new();
        if let Some(title) = get_string(input, 2) {
            edits.push(FieldEdit {
                path: FieldPath::new(vec![
                    PathStep::key(2, MapKey::String(id.to_owned())),
                    PathStep::field(2),
                ]),
                op: EditOp::Set(FieldValue::String(Arc::from(title))),
            });
        }
        if let Some(body) = get_string(input, 3) {
            edits.push(FieldEdit {
                path: FieldPath::new(vec![
                    PathStep::key(2, MapKey::String(id.to_owned())),
                    PathStep::field(3),
                ]),
                op: EditOp::Set(FieldValue::String(Arc::from(body))),
            });
        }
        if edits.is_empty() {
            return Err((
                -32602,
                "preview_patch requires `title` and/or `body`".into(),
            ));
        }

        let base_root = self.current_root();
        let preview = self
            .state
            .fork_multirep(&FieldDiff::new(edits))
            .map_err(|e| (-32602, format!("speculative fork failed: {e}")))?;
        let preview_root = preview
            .try_tree_hash()
            .map_err(|e| (-32603, format!("hash failed: {e}")))?;

        let ws_desc = self.pool.message_by_name(MSG_WORKSPACE_STATE).unwrap();
        let (_, emit_stats) = to_json_multirep(
            &self.pool,
            ws_desc,
            &preview,
            &JsonEncodeOptions::new().reuse_mode(JsonReuseMode::CanonicalOnly),
        )
        .map_err(|e| (-32603, format!("multirep json emit failed: {e}")))?;

        Ok(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (
                    1,
                    FieldValue::String(Arc::from(hex_encode(base_root.as_bytes()))),
                ),
                (
                    2,
                    FieldValue::String(Arc::from(hex_encode(preview_root.as_bytes()))),
                ),
                (
                    3,
                    FieldValue::Scalar(Scalar::Uint32(emit_stats.subtrees_reused as u32)),
                ),
            ]),
            Vec::new(),
        ))
    }

    fn tool_read_record(&self, input: &ProtoNode) -> Result<ProtoNode, (i32, String)> {
        let id = get_string(input, 1)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| (-32602, "`id` must be a non-empty string".into()))?;
        let plane = get_string(input, 2).unwrap_or("public");
        let include_proof = matches!(
            input.fields().get(&3),
            Some(FieldValue::Scalar(Scalar::Bool(true)))
        );

        // Enforce server-side session authorization before evaluating disclosure sieve.
        if !self.authorized_planes.contains(plane) {
            return Err((
                -32602,
                format!("session is not authorized for disclosure plane `{plane}`"),
            ));
        }

        let proj_mask = self.sieve.mask_for_class(plane).map_err(|e| {
            (
                -32602,
                format!("unauthorized disclosure plane `{plane}`: {e}"),
            )
        })?;

        let rec_node = self
            .lookup_record_node(id)
            .ok_or_else(|| (-32602, format!("record `{id}` not found")))?;

        // Project through ProtoArc's recursive `ProtoArc::select` using `FieldKindTable` derived
        // from `NoteRecord`'s descriptor rather than hand-filtering top-level fields.
        let rec_desc = self.pool.message_by_name(MSG_NOTE_RECORD).unwrap();
        let kinds = field_kinds(&self.pool, rec_desc)
            .map_err(|e| (-32603, format!("field kinds error: {e}")))?;
        let select_paths = projection_mask_to_paths(proj_mask);
        let rec_arc = ProtoArc::from_node(Arc::new(rec_node.clone()));
        let projected_arc = rec_arc
            .select(&select_paths, &kinds)
            .map_err(|e| (-32603, format!("projection failed: {e}")))?
            .into_arc();
        let projected_node = projected_arc.root().as_ref().clone();

        let mut out_fields = BTreeMap::from([
            (1, FieldValue::Scalar(Scalar::Uint64(self.cut))),
            (
                2,
                FieldValue::String(Arc::from(hex_encode(self.current_root().as_bytes()))),
            ),
            (
                3,
                FieldValue::Message(NodeRef::Hot(Arc::new(projected_node))),
            ),
        ]);

        if include_proof {
            let title_path = FieldPath::new(vec![
                PathStep::key(2, MapKey::String(id.to_owned())),
                PathStep::field(2),
            ]);
            let proof = self
                .state
                .as_arc()
                .prove(&title_path)
                .map_err(|e| (-32603, format!("failed to build FieldProof: {e}")))?;
            let wire = ProofEnvelope::Field(proof).to_wire_bytes();
            let mut b64 = String::new();
            encode_base64_into(&wire, &mut b64);
            out_fields.insert(4, FieldValue::String(Arc::from(b64)));
        }

        Ok(ProtoNode::new(RedactionMode::None, out_fields, Vec::new()))
    }

    fn tool_rollback_cut(
        &mut self,
        input: &ProtoNode,
        notifications: &mut Vec<String>,
    ) -> Result<ProtoNode, (i32, String)> {
        let target_cut = match input.fields().get(&1) {
            Some(FieldValue::Scalar(Scalar::Uint64(n))) => *n,
            _ => return Err((-32602, "rollback_cut requires `targetCut`".into())),
        };
        let snap = self
            .provider
            .snapshot()
            .map_err(|e| (-32603, format!("snapshot failed: {e}")))?;
        let manifest_name = format!("cut/{target_cut}");
        let manifest = snap
            .get_manifest(&manifest_name)
            .map_err(|e| (-32603, format!("read manifest failed: {e}")))?
            .ok_or_else(|| (-32602, format!("cut {target_cut} does not exist")))?;
        let target_root = *manifest
            .pinned_roots
            .first()
            .ok_or_else(|| (-32603, "corrupt cut manifest".into()))?;

        let sha = Sha256Alg::new();
        verify_closure(
            [(target_root, ExpectedBlockKind::Message)],
            Some(RedactionMode::None),
            |h| snap.get(h),
        )
        .map_err(|e| (-32603, format!("cut closure verification failed: {e}")))?;
        let store = ReaderAsBlockStore(&snap);
        let opts = DecodeOptions::untrusted();
        let cold = ProtoArc::from_cold_with_alg_and_config(
            target_root,
            &sha,
            &store,
            &opts,
            provisional_chunk_config(),
            RedactionMode::None,
        )
        .map_err(|e| (-32603, format!("load cold cut failed: {e}")))?;
        let hot = hydrate_region(&cold, &RegionMask::all(), &store)
            .map_err(|e| (-32603, format!("hydrate cut failed: {e}")))?;
        drop(snap);

        // Build a synthetic FieldDiff of records whose state changes during rollback so WatchSet
        // subscribers receive accurate notifications on rollback.
        let rollback_diff = diff_record_keys(self.state.as_arc().root(), hot.root());

        let next_state = MultiRepArc::from_arc(hot)
            .with_crep_kind(proto_crep_kind(&self.pool, MSG_WORKSPACE_STATE))
            .with_arena(Arc::clone(&self.arena));
        let next_cut = self.cut + 1;
        self.commit_candidate_cut(&next_state, next_cut)
            .map_err(|e| (-32603, format!("commit rollback cut failed: {e}")))?;

        // Advance in-memory state ONLY AFTER durable atomic commit succeeded.
        self.state = next_state;
        self.cut = next_cut;

        for wid in self.watches.match_diff(&rollback_diff) {
            if let Some(uri) = self.watch_to_uri.get(&wid) {
                let mut p = BTreeMap::new();
                p.insert("uri".into(), JsonValue::String(uri.clone()));
                let mut notif = BTreeMap::new();
                notif.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
                notif.insert(
                    "method".into(),
                    JsonValue::String("notifications/resources/updated".into()),
                );
                notif.insert("params".into(), JsonValue::Object(p));
                notifications.push(encode_json_value(&JsonValue::Object(notif)));
            }
        }

        Ok(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::Scalar(Scalar::Uint64(self.cut))),
                (
                    2,
                    FieldValue::String(Arc::from(hex_encode(self.current_root().as_bytes()))),
                ),
            ]),
            Vec::new(),
        ))
    }

    fn tool_verify_proof(&self, input: &ProtoNode) -> Result<ProtoNode, (i32, String)> {
        let root_hex = get_string(input, 1)
            .ok_or_else(|| (-32602, "verify_proof requires `rootHash`".into()))?;
        let b64 = get_string(input, 2)
            .ok_or_else(|| (-32602, "verify_proof requires `proofEnvelopeBase64`".into()))?;

        let expected_bytes = hex_decode_32(root_hex)
            .ok_or_else(|| (-32602, "rootHash must be 64 hex chars".into()))?;
        let expected_root = TreeHash::sha256(expected_bytes);
        let wire = decode_base64(b64).map_err(|e| (-32602, format!("invalid base64: {e}")))?;
        let env = decode_proof_envelope(&wire)
            .map_err(|e| (-32602, format!("invalid ProofEnvelope: {e}")))?;

        let (valid, proven_value, proven_path) = match env {
            ProofEnvelope::Field(fp) => {
                let ok = verify_proof(expected_root, &fp, RedactionMode::None);
                if ok {
                    let val = match &fp.value {
                        ProofValue::StringInline(s) => s.clone(),
                        other => format!("{other:?}"),
                    };
                    let path_str = format_field_path(&fp.path);
                    (true, val, path_str)
                } else {
                    (false, String::new(), String::new())
                }
            }
            _ => (false, String::new(), String::new()),
        };

        let mut out = BTreeMap::from([(1, FieldValue::Scalar(Scalar::Bool(valid)))]);
        if !proven_value.is_empty() {
            out.insert(2, FieldValue::String(Arc::from(proven_value)));
        }
        if !proven_path.is_empty() {
            out.insert(3, FieldValue::String(Arc::from(proven_path)));
        }
        Ok(ProtoNode::new(RedactionMode::None, out, Vec::new()))
    }

    fn handle_resources_list(&self) -> JsonValue {
        let mut resources = Vec::new();
        let mut push_key = |k: &MapKey| {
            if let MapKey::String(id) = k {
                let mut r = BTreeMap::new();
                r.insert(
                    "uri".into(),
                    JsonValue::String(format!("protoarc://records/{id}")),
                );
                r.insert("name".into(), JsonValue::String(id.clone()));
                r.insert(
                    "mimeType".into(),
                    JsonValue::String("application/json".into()),
                );
                resources.push(JsonValue::Object(r));
            }
        };
        match self.state.as_arc().root().fields().get(&2) {
            Some(FieldValue::Map(m)) => {
                for k in m.keys() {
                    push_key(k);
                }
            }
            Some(FieldValue::MerkleMap(mm)) => {
                if let Ok(entries) = mm.collect_entries_checked() {
                    for k in entries.keys() {
                        push_key(k);
                    }
                }
            }
            _ => {}
        }
        let mut out = BTreeMap::new();
        out.insert("resources".into(), JsonValue::Array(resources));
        JsonValue::Object(out)
    }

    fn handle_resources_read(&self, params: &JsonValue) -> Result<JsonValue, (i32, String)> {
        let Some(uri) = params.get("uri").and_then(JsonValue::as_str) else {
            return Err((-32602, "resources/read requires `uri`".into()));
        };
        let Some(id) = uri.strip_prefix("protoarc://records/") else {
            return Err((-32602, format!("unsupported resource uri `{uri}`")));
        };
        let read_input = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::String(Arc::from(id))),
                (2, FieldValue::String(Arc::from("public"))),
            ]),
            Vec::new(),
        );
        let out_node = self.tool_read_record(&read_input)?;
        let out_desc = self.pool.message_by_name(MSG_READ_OUTPUT).unwrap();
        let json_bytes = to_json_with_options(
            &self.pool,
            out_desc,
            &out_node,
            &JsonEncodeOptions::new().emit_int64_as_strings(false),
        )
        .map_err(|e| (-32603, format!("encode resource json: {e}")))?;

        let mut item = BTreeMap::new();
        item.insert("uri".into(), JsonValue::String(uri.to_owned()));
        item.insert(
            "mimeType".into(),
            JsonValue::String("application/json".into()),
        );
        item.insert(
            "text".into(),
            JsonValue::String(String::from_utf8(json_bytes).unwrap()),
        );
        let mut out = BTreeMap::new();
        out.insert(
            "contents".into(),
            JsonValue::Array(vec![JsonValue::Object(item)]),
        );
        Ok(JsonValue::Object(out))
    }

    fn handle_resources_subscribe(
        &mut self,
        params: &JsonValue,
    ) -> Result<JsonValue, (i32, String)> {
        let Some(uri) = params.get("uri").and_then(JsonValue::as_str) else {
            return Err((-32602, "resources/subscribe requires `uri`".into()));
        };
        let Some(id) = uri.strip_prefix("protoarc://records/") else {
            return Err((-32602, format!("unsupported resource uri `{uri}`")));
        };
        let wid = *self.uri_to_watch.entry(uri.to_owned()).or_insert_with(|| {
            let wid = WatchId(self.next_watch_id);
            self.next_watch_id += 1;
            wid
        });
        self.watch_to_uri.insert(wid, uri.to_owned());
        self.watches.watch(
            wid,
            vec![FieldPath::new(vec![PathStep::key(
                2,
                MapKey::String(id.to_owned()),
            )])],
        );
        Ok(JsonValue::Object(BTreeMap::new()))
    }

    fn handle_resources_unsubscribe(
        &mut self,
        params: &JsonValue,
    ) -> Result<JsonValue, (i32, String)> {
        let Some(uri) = params.get("uri").and_then(JsonValue::as_str) else {
            return Err((-32602, "resources/unsubscribe requires `uri`".into()));
        };
        if let Some(wid) = self.uri_to_watch.remove(uri) {
            self.watch_to_uri.remove(&wid);
            self.watches.unwatch(wid);
        }
        Ok(JsonValue::Object(BTreeMap::new()))
    }

    fn lookup_record_node(&self, id: &str) -> Option<&ProtoNode> {
        let key = MapKey::String(id.to_owned());
        match self.state.as_arc().root().fields().get(&2)? {
            FieldValue::Map(m) => match m.get(&key)? {
                FieldValue::Message(NodeRef::Hot(n)) => Some(n),
                _ => None,
            },
            FieldValue::MerkleMap(mm) => match mm.get(&key)? {
                FieldValue::Message(NodeRef::Hot(n)) => Some(n),
                _ => None,
            },
            _ => None,
        }
    }

    /// Atomically stage and commit the candidate Cut (`cut/{next_cut}` + `cut/head`) AND the
    /// incremental bipartite representation index (`rep/index`) in ONE [`WriteTransaction`].
    ///
    /// Leaves in-memory state and `RepArena` dirty tracking completely unchanged if commit fails.
    fn commit_candidate_cut(
        &self,
        next_state: &MultiRepArc,
        next_cut: u64,
    ) -> Result<(), protoarc::StoreError> {
        let sha = Sha256Alg::new();
        let snap = self.provider.snapshot()?;
        let mut tx = self.provider.begin_write()?;
        let root = dehydrate_into_tx(next_state.as_arc(), &sha, &snap, &mut tx)
            .map_err(|e| -> protoarc::StoreError { Box::new(e) })?;
        let manifest =
            PublishedManifest::new(next_cut, "protoarc-mcp-cut/1", vec![root], Bytes::new());
        tx.publish_manifest(&format!("cut/{next_cut}"), &manifest)?;
        tx.publish_manifest("cut/head", &manifest)?;
        let rep_plan = self.arena.stage_into_tx(&snap, &mut tx, "rep/index")?;
        tx.commit(SyncMode::Synced)?;
        self.arena.acknowledge_staged(&rep_plan);
        Ok(())
    }
}

fn build_static_runtime() -> (Arc<DescriptorPool>, SourceComments, UseClassSieve) {
    let pool =
        Arc::new(DescriptorPool::decode(MCP_NOTES_FDS).expect("bundled mcp_notes.fds must decode"));
    let comments = SourceComments::from_fds_bytes(MCP_NOTES_FDS)
        .expect("bundled source_code_info must decode");

    // Declare `public` vs `confidential` disclosure planes on `NoteRecord`.
    let mut sieve = UseClassSieve::new();
    sieve.register_path(&[1], ["public", "confidential"], false);
    sieve.register_path(&[2], ["public", "confidential"], false);
    sieve.register_path(&[3], ["public", "confidential"], false);
    sieve.register_path(&[4], ["public", "confidential"], false);
    sieve.register_path(&[5], ["confidential"], false);

    (pool, comments, sieve)
}

fn proto_crep_kind(pool: &DescriptorPool, msg_name: &str) -> CrepKind {
    let desc = pool
        .message_by_name(msg_name)
        .expect("bundled descriptor must exist");
    CrepKind::proto_message_with_schema(msg_name, schema_fingerprint(pool, desc))
}

fn projection_mask_to_paths(mask: &ProjectionMask) -> Vec<FieldPath> {
    fn walk(mask: &ProjectionMask, prefix: &mut Vec<PathStep>, out: &mut Vec<FieldPath>) {
        for (&fnum, sub) in &mask.fields {
            prefix.push(PathStep::field(fnum));
            match sub {
                None => out.push(FieldPath::new(prefix.clone())),
                Some(child) => walk(child, prefix, out),
            }
            prefix.pop();
        }
    }
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    walk(mask, &mut prefix, &mut out);
    out
}

fn collect_record_hashes(root: &ProtoNode) -> BTreeMap<String, TreeHash> {
    let mut out = BTreeMap::new();
    let collect_map = |entries: &BTreeMap<MapKey, FieldValue>,
                       out: &mut BTreeMap<String, TreeHash>| {
        for (k, v) in entries {
            if let (MapKey::String(id), FieldValue::Message(NodeRef::Hot(n))) = (k, v)
                && let Ok(h) = n.try_tree_hash()
            {
                out.insert(id.clone(), h);
            }
        }
    };
    match root.fields().get(&2) {
        Some(FieldValue::Map(m)) => collect_map(m, &mut out),
        Some(FieldValue::MerkleMap(mm)) => {
            if let Ok(entries) = mm.collect_entries_checked() {
                collect_map(&entries, &mut out);
            }
        }
        _ => {}
    }
    out
}

fn diff_record_keys(before: &ProtoNode, after: &ProtoNode) -> FieldDiff {
    let old_map = collect_record_hashes(before);
    let new_map = collect_record_hashes(after);
    let mut edits = Vec::new();
    let keys: BTreeSet<&String> = old_map.keys().chain(new_map.keys()).collect();
    for k in keys {
        if old_map.get(k) != new_map.get(k) {
            edits.push(FieldEdit {
                path: FieldPath::new(vec![PathStep::key(2, MapKey::String(k.clone()))]),
                op: EditOp::Remove,
            });
        }
    }
    FieldDiff::new(edits)
}

fn format_field_path(path: &FieldPath) -> String {
    let mut out = String::new();
    for (i, step) in path.steps().iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        use std::fmt::Write as _;
        let _ = write!(out, "#{}", step.field_number);
        if let Some(sub) = &step.subscript {
            match sub {
                Subscript::Index(idx) => {
                    let _ = write!(out, "[{idx}]");
                }
                Subscript::Key(MapKey::String(s)) => {
                    let _ = write!(out, "[{s:?}]");
                }
                Subscript::Key(k) => {
                    let _ = write!(out, "[{k:?}]");
                }
                _ => out.push_str("[*]"),
            }
        }
    }
    out
}

fn get_string(node: &ProtoNode, fnum: u32) -> Option<&str> {
    match node.fields().get(&fnum)? {
        FieldValue::String(s) => Some(s.as_ref()),
        _ => None,
    }
}

fn jsonrpc_ok(id: JsonValue, result: JsonValue) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    obj.insert("id".into(), id);
    obj.insert("result".into(), result);
    JsonValue::Object(obj)
}

fn jsonrpc_error(id: JsonValue, code: i32, message: &str) -> JsonValue {
    let mut err = BTreeMap::new();
    err.insert("code".into(), JsonValue::Number(code.to_string()));
    err.insert("message".into(), JsonValue::String(message.to_owned()));
    let mut obj = BTreeMap::new();
    obj.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    obj.insert("id".into(), id);
    obj.insert("error".into(), JsonValue::Object(err));
    JsonValue::Object(obj)
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
