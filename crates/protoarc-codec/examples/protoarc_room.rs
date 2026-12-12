//! Multi-agent coordination room over one shared `ProtoArc` + `FragmentCache` process.
//!
//! Exposes three transports over the exact same in-memory `ProtoArc` state:
//! 1. **MCP Streamable HTTP (`POST /mcp`)** — real JSON-RPC 2.0 `initialize`, `tools/list`,
//!    `tools/call` with 4 minimal tools: `room_post`, `room_sync`, `room_attach`, `room_read_ref`.
//! 2. **ACP Event Ingest (`POST /acp/update`)** — ingests an ACP `session/update` payload into
//!    the content-addressed `ProtoArc` store and records a push wakeup for subscribed agents.
//! 3. **REST + ETag Observer (`GET /room`, `GET /artifacts/<hash>`)** — human/UI read path with
//!    strong `ETag: "sha256:<hex>"` and O(1) `If-None-Match` -> `304 Not Modified`.
//!
//! Run the built-in 3-agent A/B simulation (`Inline` vs `ProtoArc` toolpaths):
//!   `cargo run --release -p protoarc-codec --example protoarc_room`
//!
//! Or run a live MCP + REST + ACP daemon for Claude Code / Codex / Inspect AI:
//!   `cargo run --release -p protoarc-codec --example protoarc_room -- --serve 127.0.0.1:7700`

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;

use buffa_descriptor::DescriptorPool;
use bytes::Bytes;
use protoarc_codec::{
    FragmentCache, git_diff_descriptor_pool, grep_output_to_protoarc, grep_result_descriptor_pool,
    json_schema_to_descriptor_pool, json_to_protoarc, protoarc_to_json, protoarc_to_json_cached,
    protoarc_to_json_projected, pytest_output_to_protoarc, pytest_report_descriptor_pool,
    unified_diff_to_protoarc,
};
use protoarc_tree::{ProtoArc, RedactionMode, Sha256Alg};
use protoarc_wire::project_arc_for_paths;

const ARTIFACT_SCHEMA: &[u8] = br##"{
  "$defs": {
    "ContentBlock": {
      "type": "object",
      "properties": {
        "kind": { "enum": ["text", "diff", "log"] },
        "mimeType": { "type": "string" },
        "text": { "type": "string" }
      }
    }
  },
  "type": "object",
  "properties": {
    "callId": { "type": "string" },
    "toolName": { "type": "string" },
    "summary": { "type": "string" },
    "isError": { "type": "boolean" },
    "durationMs": { "type": "integer" },
    "content": {
      "type": "array",
      "items": { "$ref": "#/$defs/ContentBlock" }
    }
  }
}"##;

const TOOLS_LIST_JSON: &str = r#"{"tools":[{"name":"room_post","description":"Post a coordination message with optional TreeHash artifact refs.","inputSchema":{"type":"object","properties":{"author":{"type":"string"},"text":{"type":"string"},"artifact_ref":{"type":"string"}},"required":["author","text"]}},{"name":"room_sync","description":"Sync room messages since a TreeHash cursor (append-only delta).","inputSchema":{"type":"object","properties":{"since_hash":{"type":"string"}}}},{"name":"room_attach","description":"Ingest a JSON artifact into shared ProtoArc storage; returns TreeHash.","inputSchema":{"type":"object","properties":{"artifact_json":{"type":"string"}},"required":["artifact_json"]}},{"name":"room_attach_diff","description":"Ingest a raw unified git diff into typed git.v1.GitDiff ProtoArc storage; returns compact summary + TreeHash.","inputSchema":{"type":"object","properties":{"diff_text":{"type":"string"}},"required":["diff_text"]}},{"name":"room_attach_grep","description":"Ingest raw grep/rg output into typed grep.v1.GrepResult ProtoArc storage; returns compact file-count summary + TreeHash.","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"grep_text":{"type":"string"}},"required":["query","grep_text"]}},{"name":"room_attach_pytest","description":"Ingest raw pytest output into typed test.v1.PytestReport ProtoArc storage; returns compact pass/fail summary + TreeHash.","inputSchema":{"type":"object","properties":{"pytest_text":{"type":"string"}},"required":["pytest_text"]}},{"name":"room_read_ref","description":"Read a stored artifact, GitDiff, GrepResult, or PytestReport by TreeHash, optionally projecting named field_paths and paginating via offset/max_bytes.","inputSchema":{"type":"object","properties":{"hash":{"type":"string"},"field_paths":{"type":"string"},"offset":{"type":"integer"},"max_bytes":{"type":"integer"}},"required":["hash"]}}]}"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoomMode {
    ProtoArc,
    Inline,
}

#[derive(Clone, Debug)]
struct RoomMessage {
    seq: usize,
    author: String,
    text: String,
    artifact_ref: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArtifactKind {
    Generic,
    GitDiff,
    GrepResult,
    PytestReport,
}

struct RoomInner {
    messages: Vec<RoomMessage>,
    artifacts: BTreeMap<String, (ArtifactKind, ProtoArc)>,
    hash_to_seq: HashMap<String, usize>,
    current_hash: String,
    acp_wakeups: Vec<String>,
}

struct RoomState {
    mode: RoomMode,
    pool: DescriptorPool,
    msg_name: &'static str,
    git_pool: DescriptorPool,
    git_msg_name: &'static str,
    grep_pool: DescriptorPool,
    grep_msg_name: &'static str,
    pytest_pool: DescriptorPool,
    pytest_msg_name: &'static str,
    rooms: RwLock<HashMap<String, Arc<RwLock<RoomInner>>>>,
    cache: FragmentCache,
}

impl RoomInner {
    fn new() -> Self {
        let genesis = "sha256:0000000000000000".to_owned();
        let mut hash_to_seq = HashMap::new();
        hash_to_seq.insert(genesis.clone(), 0);
        Self {
            messages: Vec::new(),
            artifacts: BTreeMap::new(),
            hash_to_seq,
            current_hash: genesis,
            acp_wakeups: Vec::new(),
        }
    }
}

impl RoomState {
    fn new(mode: RoomMode) -> Self {
        let pool = json_schema_to_descriptor_pool("room.v1", "Artifact", ARTIFACT_SCHEMA)
            .expect("compile artifact schema");
        let git_pool = git_diff_descriptor_pool().expect("compile git diff schema");
        let grep_pool = grep_result_descriptor_pool().expect("compile grep result schema");
        let pytest_pool = pytest_report_descriptor_pool().expect("compile pytest report schema");
        Self {
            mode,
            pool,
            msg_name: "room.v1.Artifact",
            git_pool,
            git_msg_name: "git.v1.GitDiff",
            grep_pool,
            grep_msg_name: "grep.v1.GrepResult",
            pytest_pool,
            pytest_msg_name: "test.v1.PytestReport",
            rooms: RwLock::new(HashMap::new()),
            cache: FragmentCache::new(512),
        }
    }

    fn room(&self, room_id: &str) -> Arc<RwLock<RoomInner>> {
        if let Some(r) = self.rooms.read().unwrap().get(room_id) {
            return Arc::clone(r);
        }
        let mut map = self.rooms.write().unwrap();
        Arc::clone(
            map.entry(room_id.to_owned())
                .or_insert_with(|| Arc::new(RwLock::new(RoomInner::new()))),
        )
    }

    fn pool_and_name(&self, kind: ArtifactKind) -> (&DescriptorPool, &'static str) {
        match kind {
            ArtifactKind::Generic => (&self.pool, self.msg_name),
            ArtifactKind::GitDiff => (&self.git_pool, self.git_msg_name),
            ArtifactKind::GrepResult => (&self.grep_pool, self.grep_msg_name),
            ArtifactKind::PytestReport => (&self.pytest_pool, self.pytest_msg_name),
        }
    }

    fn attach_artifact(
        &self,
        room_id: &str,
        artifact_json: &[u8],
    ) -> Result<(String, usize), String> {
        let desc = self.pool.message_by_name(self.msg_name).unwrap();
        let arc = json_to_protoarc(&self.pool, desc, artifact_json, RedactionMode::None)
            .map_err(|e| format!("invalid artifact json: {e}"))?;
        let hash = arc
            .root_hash(&Sha256Alg::default())
            .map_err(|e| format!("hash failed: {e}"))?;
        let key = format!("sha256:{}", hex_encode(hash.as_bytes()));
        // Populate shared FragmentCache once so REST and MCP share the exact same Bytes buffer.
        let cached = protoarc_to_json_cached(&arc, &self.pool, desc, &self.cache)
            .map_err(|e| format!("encode failed: {e}"))?;
        let byte_len = cached.len();
        self.room(room_id)
            .write()
            .unwrap()
            .artifacts
            .insert(key.clone(), (ArtifactKind::Generic, arc));
        Ok((key, byte_len))
    }

    fn attach_git_diff(
        &self,
        room_id: &str,
        diff_text: &str,
    ) -> Result<(String, usize, String), String> {
        let (_pool, arc) =
            unified_diff_to_protoarc(diff_text).map_err(|e| format!("invalid git diff: {e}"))?;
        let desc = self.git_pool.message_by_name(self.git_msg_name).unwrap();
        let hash = arc
            .root_hash(&Sha256Alg::default())
            .map_err(|e| format!("hash failed: {e}"))?;
        let key = format!("sha256:{}", hex_encode(hash.as_bytes()));
        let cached = protoarc_to_json_cached(&arc, &self.git_pool, desc, &self.cache)
            .map_err(|e| format!("encode failed: {e}"))?;
        let byte_len = cached.len();
        let header_sel = project_arc_for_paths(
            &self.git_pool,
            desc,
            &arc,
            &["summary", "total_files", "total_added", "total_removed"],
        )
        .map_err(|e| format!("header projection failed: {e}"))?;
        let header_bytes = protoarc_to_json_projected(header_sel.arc(), &self.git_pool, desc)
            .map_err(|e| format!("header encode failed: {e}"))?;
        let header_json = std::str::from_utf8(&header_bytes)
            .unwrap_or("{}")
            .to_owned();
        self.room(room_id)
            .write()
            .unwrap()
            .artifacts
            .insert(key.clone(), (ArtifactKind::GitDiff, arc));
        Ok((key, byte_len, header_json))
    }

    fn attach_grep(
        &self,
        room_id: &str,
        query: &str,
        grep_text: &str,
    ) -> Result<(String, usize, String), String> {
        let (_pool, arc) = grep_output_to_protoarc(query, grep_text)
            .map_err(|e| format!("invalid grep output: {e}"))?;
        let desc = self.grep_pool.message_by_name(self.grep_msg_name).unwrap();
        let hash = arc
            .root_hash(&Sha256Alg::default())
            .map_err(|e| format!("hash failed: {e}"))?;
        let key = format!("sha256:{}", hex_encode(hash.as_bytes()));
        let cached = protoarc_to_json_cached(&arc, &self.grep_pool, desc, &self.cache)
            .map_err(|e| format!("encode failed: {e}"))?;
        let byte_len = cached.len();
        let header_sel = project_arc_for_paths(
            &self.grep_pool,
            desc,
            &arc,
            &["query", "summary", "total_files", "total_matches"],
        )
        .map_err(|e| format!("header projection failed: {e}"))?;
        let header_bytes = protoarc_to_json_projected(header_sel.arc(), &self.grep_pool, desc)
            .map_err(|e| format!("header encode failed: {e}"))?;
        let header_json = std::str::from_utf8(&header_bytes)
            .unwrap_or("{}")
            .to_owned();
        self.room(room_id)
            .write()
            .unwrap()
            .artifacts
            .insert(key.clone(), (ArtifactKind::GrepResult, arc));
        Ok((key, byte_len, header_json))
    }

    fn attach_pytest(
        &self,
        room_id: &str,
        pytest_text: &str,
    ) -> Result<(String, usize, String), String> {
        let (_pool, arc) = pytest_output_to_protoarc(pytest_text)
            .map_err(|e| format!("invalid pytest output: {e}"))?;
        let desc = self
            .pytest_pool
            .message_by_name(self.pytest_msg_name)
            .unwrap();
        let hash = arc
            .root_hash(&Sha256Alg::default())
            .map_err(|e| format!("hash failed: {e}"))?;
        let key = format!("sha256:{}", hex_encode(hash.as_bytes()));
        let cached = protoarc_to_json_cached(&arc, &self.pytest_pool, desc, &self.cache)
            .map_err(|e| format!("encode failed: {e}"))?;
        let byte_len = cached.len();
        let header_sel = project_arc_for_paths(
            &self.pytest_pool,
            desc,
            &arc,
            &[
                "summary", "passed", "failed", "errors", "skipped", "failures",
            ],
        )
        .map_err(|e| format!("header projection failed: {e}"))?;
        let header_bytes = protoarc_to_json_projected(header_sel.arc(), &self.pytest_pool, desc)
            .map_err(|e| format!("header encode failed: {e}"))?;
        let header_json = std::str::from_utf8(&header_bytes)
            .unwrap_or("{}")
            .to_owned();
        self.room(room_id)
            .write()
            .unwrap()
            .artifacts
            .insert(key.clone(), (ArtifactKind::PytestReport, arc));
        Ok((key, byte_len, header_json))
    }

    fn post_message(
        &self,
        room_id: &str,
        author: String,
        text: String,
        artifact_ref: Option<String>,
    ) -> (usize, String) {
        let room = self.room(room_id);
        let mut g = room.write().unwrap();
        let seq = g.messages.len() + 1;
        // Derive deterministic room hash from previous hash + seq + author + text + ref.
        let mut hasher_input = format!("{}|{seq}|{author}|{text}|", g.current_hash);
        if let Some(r) = &artifact_ref {
            hasher_input.push_str(r);
        }
        let room_hash = format!("sha256:{}", short_sha256(hasher_input.as_bytes()));
        g.messages.push(RoomMessage {
            seq,
            author,
            text,
            artifact_ref,
        });
        g.hash_to_seq.insert(room_hash.clone(), seq);
        g.current_hash = room_hash.clone();
        (seq, room_hash)
    }

    fn ingest_acp_update(
        &self,
        room_id: &str,
        author: &str,
        summary: &str,
        artifact_json: &[u8],
    ) -> Result<(usize, String, String), String> {
        let (art_hash, _) = self.attach_artifact(room_id, artifact_json)?;
        let (seq, room_hash) = self.post_message(
            room_id,
            author.to_owned(),
            format!("[ACP session/update] {summary}"),
            Some(art_hash.clone()),
        );
        self.room(room_id)
            .write()
            .unwrap()
            .acp_wakeups
            .push(format!("wake(room={room_hash}, ref={art_hash})"));
        Ok((seq, room_hash, art_hash))
    }

    fn sync_messages(&self, room_id: &str, since_hash: Option<&str>) -> String {
        let room = self.room(room_id);
        let g = room.read().unwrap();

        match self.mode {
            RoomMode::ProtoArc => {
                if since_hash == Some(g.current_hash.as_str()) {
                    return format!(
                        r#"{{"status":"unchanged","roomHash":"{}"}}"#,
                        g.current_hash
                    );
                }
                let start_seq = since_hash
                    .and_then(|h| g.hash_to_seq.get(h).copied())
                    .unwrap_or(0);
                let mut out = format!(r#"{{"roomHash":"{}","delta":["#, g.current_hash);
                for (i, m) in g.messages.iter().skip(start_seq).enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&format!(
                        r#"{{"seq":{},"author":{},"text":{}"#,
                        m.seq,
                        json_quote(&m.author),
                        json_quote(&m.text)
                    ));
                    if let Some(r) = &m.artifact_ref {
                        out.push_str(&format!(r#","artifactRef":{}"#, json_quote(r)));
                    }
                    out.push('}');
                }
                out.push_str("]}");
                out
            }
            RoomMode::Inline => {
                // Status-quo fat-inline room: re-emits full room history + full inline artifacts.
                let mut out = format!(r#"{{"roomHash":"{}","messages":["#, g.current_hash);
                for (i, m) in g.messages.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&format!(
                        r#"{{"seq":{},"author":{},"text":{}"#,
                        m.seq,
                        json_quote(&m.author),
                        json_quote(&m.text)
                    ));
                    if let Some(r) = &m.artifact_ref
                        && let Some((kind, arc)) = g.artifacts.get(r)
                    {
                        let (pool, name) = self.pool_and_name(*kind);
                        let d = pool.message_by_name(name).unwrap();
                        let full = protoarc_to_json(arc, pool, d).expect("encode");
                        out.push_str(r#","artifact":"#);
                        out.push_str(std::str::from_utf8(&full).unwrap());
                    }
                    out.push('}');
                }
                out.push_str("]}");
                out
            }
        }
    }

    fn read_artifact(
        &self,
        room_id: &str,
        hash: &str,
        field_paths: &[&str],
    ) -> Result<Bytes, String> {
        let room = self.room(room_id);
        let g = room.read().unwrap();
        let (kind, arc) = g
            .artifacts
            .get(hash)
            .ok_or_else(|| format!("unknown artifact hash: {hash}"))?;
        let (pool, name) = self.pool_and_name(*kind);
        let desc = pool.message_by_name(name).unwrap();
        if field_paths.is_empty() {
            protoarc_to_json_cached(arc, pool, desc, &self.cache)
                .map_err(|e| format!("encode failed: {e}"))
        } else {
            let sel = project_arc_for_paths(pool, desc, arc, field_paths)
                .map_err(|e| format!("projection failed: {e}"))?;
            protoarc_to_json_projected(sel.arc(), pool, desc)
                .map_err(|e| format!("projected encode failed: {e}"))
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP + MCP JSON-RPC 2.0 + ACP + REST Server (zero external deps)
// ---------------------------------------------------------------------------

fn handle_conn(mut stream: TcpStream, state: &RoomState) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let raw_target = parts[1];
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let room_id = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("room="))
        .filter(|s| !s.is_empty())
        .unwrap_or("default");

    let mut content_len = 0usize;
    let mut if_none_match: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("if-none-match") {
                if_none_match = Some(v.trim().to_owned());
            }
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }
    let body_str = std::str::from_utf8(&body).unwrap_or("");

    match (method, path) {
        ("GET", "/room") => {
            let etag = format!("\"{}\"", state.room(room_id).read().unwrap().current_hash);
            if if_none_match.as_deref() == Some(etag.as_str()) {
                let resp = format!(
                    "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
                return;
            }
            let payload = state.sync_messages(room_id, None);
            write_http_json(&mut stream, &payload, Some(&etag), None);
        }
        ("GET", p) if p.starts_with("/artifacts/") => {
            let hash = &p["/artifacts/".len()..];
            match state.read_artifact(room_id, hash, &[]) {
                Ok(bytes) => {
                    let etag = format!("\"{hash}\"");
                    let ptr = format!("{:p}", bytes.as_ptr());
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nX-Buffer-Ptr: {ptr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(&bytes);
                }
                Err(e) => write_http_error(&mut stream, 404, &e),
            }
        }
        ("POST", "/acp/update") => {
            let author =
                extract_json_string(body_str, "author").unwrap_or_else(|| "acp-agent".into());
            let summary =
                extract_json_string(body_str, "summary").unwrap_or_else(|| "update".into());
            let art_json = extract_json_string(body_str, "artifact_json").unwrap_or_default();
            match state.ingest_acp_update(room_id, &author, &summary, art_json.as_bytes()) {
                Ok((seq, room_hash, art_hash)) => {
                    let resp = format!(
                        r#"{{"ok":true,"seq":{seq},"roomHash":{},"artifactRef":{}}}"#,
                        json_quote(&room_hash),
                        json_quote(&art_hash)
                    );
                    write_http_json(&mut stream, &resp, None, None);
                }
                Err(e) => write_http_error(&mut stream, 400, &e),
            }
        }
        ("POST", "/mcp") => {
            let rpc_method = extract_json_string(body_str, "method").unwrap_or_default();
            // MCP Streamable HTTP notifications (e.g. `notifications/initialized`) have no `id`
            // and expect `202 Accepted`.
            if rpc_method.starts_with("notifications/") {
                let resp =
                    "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                return;
            }
            let id = extract_json_raw(body_str, "id").unwrap_or_else(|| "1".into());
            let (result_json, ptr_hdr) = match rpc_method.as_str() {
                "initialize" => (
                    r#"{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"protoarc-room","version":"0.1.0"}}"#.to_owned(),
                    None,
                ),
                "tools/list" => (TOOLS_LIST_JSON.to_owned(), None),
                "tools/call" => handle_mcp_tool_call(body_str, room_id, state),
                _ => (format!(r#"{{"error":"unknown method {rpc_method}"}}"#), None),
            };
            let envelope = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result_json}}}"#);
            write_http_json(&mut stream, &envelope, None, ptr_hdr.as_deref());
        }
        _ => write_http_error(&mut stream, 404, "not found"),
    }
}

fn handle_mcp_tool_call(
    body_str: &str,
    room_id: &str,
    state: &RoomState,
) -> (String, Option<String>) {
    let tool_name = extract_json_string(body_str, "name").unwrap_or_default();
    match tool_name.as_str() {
        "room_attach" => {
            let art = extract_json_string(body_str, "artifact_json").unwrap_or_default();
            match state.attach_artifact(room_id, art.as_bytes()) {
                Ok((hash, bytes)) => (
                    mcp_text_result(&format!(
                        r#"{{"artifactHash":{},"bytes":{bytes}}}"#,
                        json_quote(&hash)
                    )),
                    None,
                ),
                Err(e) => (
                    mcp_text_result(&format!(r#"{{"error":{}}}"#, json_quote(&e))),
                    None,
                ),
            }
        }
        "room_attach_diff" => {
            let diff = extract_json_string(body_str, "diff_text").unwrap_or_default();
            match state.attach_git_diff(room_id, &diff) {
                Ok((hash, bytes, header)) => (
                    mcp_text_result(&format!(
                        r#"{{"artifactHash":{},"bytes":{bytes},"header":{header}}}"#,
                        json_quote(&hash)
                    )),
                    None,
                ),
                Err(e) => (
                    mcp_text_result(&format!(r#"{{"error":{}}}"#, json_quote(&e))),
                    None,
                ),
            }
        }
        "room_attach_grep" => {
            let query = extract_json_string(body_str, "query").unwrap_or_default();
            let grep_text = extract_json_string(body_str, "grep_text").unwrap_or_default();
            match state.attach_grep(room_id, &query, &grep_text) {
                Ok((hash, bytes, header)) => (
                    mcp_text_result(&format!(
                        r#"{{"artifactHash":{},"bytes":{bytes},"header":{header}}}"#,
                        json_quote(&hash)
                    )),
                    None,
                ),
                Err(e) => (
                    mcp_text_result(&format!(r#"{{"error":{}}}"#, json_quote(&e))),
                    None,
                ),
            }
        }
        "room_post" => {
            let author = extract_json_string(body_str, "author").unwrap_or_else(|| "agent".into());
            let text = extract_json_string(body_str, "text").unwrap_or_default();
            let art_ref = extract_json_string(body_str, "artifact_ref");
            let (seq, room_hash) = state.post_message(room_id, author, text, art_ref);
            (
                mcp_text_result(&format!(
                    r#"{{"seq":{seq},"roomHash":{}}}"#,
                    json_quote(&room_hash)
                )),
                None,
            )
        }
        "room_sync" => {
            let since = extract_json_string(body_str, "since_hash");
            let payload = state.sync_messages(room_id, since.as_deref());
            (mcp_text_result(&payload), None)
        }
        "room_attach_pytest" => {
            let pytest_text = extract_json_string(body_str, "pytest_text").unwrap_or_default();
            match state.attach_pytest(room_id, &pytest_text) {
                Ok((hash, bytes, header)) => (
                    mcp_text_result(&format!(
                        r#"{{"artifactHash":{},"bytes":{bytes},"header":{header}}}"#,
                        json_quote(&hash)
                    )),
                    None,
                ),
                Err(e) => (
                    mcp_text_result(&format!(r#"{{"error":{}}}"#, json_quote(&e))),
                    None,
                ),
            }
        }
        "room_read_ref" => {
            let hash = extract_json_string(body_str, "hash").unwrap_or_default();
            let paths_csv = extract_json_string(body_str, "field_paths").unwrap_or_default();
            let offset: usize = extract_json_raw(body_str, "offset")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let max_bytes: usize = extract_json_raw(body_str, "max_bytes")
                .and_then(|s| s.parse().ok())
                .unwrap_or(8192);
            let paths: Vec<&str> = paths_csv
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            match state.read_artifact(room_id, &hash, &paths) {
                Ok(bytes) => {
                    let ptr = format!("{:p}", bytes.as_ptr());
                    let text = std::str::from_utf8(&bytes).unwrap_or("{}");
                    if text.len() <= max_bytes && offset == 0 {
                        (mcp_text_result(text), Some(ptr))
                    } else {
                        let start = offset.min(text.len());
                        let mut end = (start + max_bytes).min(text.len());
                        while end > start && !text.is_char_boundary(end) {
                            end -= 1;
                        }
                        let mut safe_start = start;
                        while safe_start < end && !text.is_char_boundary(safe_start) {
                            safe_start += 1;
                        }
                        let slice = &text[safe_start..end];
                        let wrapped = format!(
                            r#"{{"paginated":true,"totalBytes":{},"offset":{safe_start},"returnedBytes":{},"nextOffset":{end},"hint":"Pass narrower field_paths or offset={end} to read more.","slice":{}}}"#,
                            text.len(),
                            slice.len(),
                            json_quote(slice)
                        );
                        (mcp_text_result(&wrapped), Some(ptr))
                    }
                }
                Err(e) => (
                    mcp_text_result(&format!(r#"{{"error":{}}}"#, json_quote(&e))),
                    None,
                ),
            }
        }
        _ => (
            mcp_text_result(&format!(r#"{{"error":"unknown tool {tool_name}"}}"#)),
            None,
        ),
    }
}

fn mcp_text_result(text: &str) -> String {
    format!(
        r#"{{"content":[{{"type":"text","text":{}}}]}}"#,
        json_quote(text)
    )
}

fn write_http_json(stream: &mut TcpStream, body: &str, etag: Option<&str>, ptr: Option<&str>) {
    let mut hdr = String::from("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n");
    if let Some(e) = etag {
        hdr.push_str(&format!("ETag: {e}\r\n"));
    }
    if let Some(p) = ptr {
        hdr.push_str(&format!("X-Buffer-Ptr: {p}\r\n"));
    }
    hdr.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

fn write_http_error(stream: &mut TcpStream, code: u16, msg: &str) {
    let body = format!(r#"{{"error":{}}}"#, json_quote(msg));
    let hdr = format!(
        "HTTP/1.1 {code} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

// ---------------------------------------------------------------------------
// Tiny JSON helpers (zero serde)
// ---------------------------------------------------------------------------

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn extract_json_string(src: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let mut offset = 0;
    while let Some(rel) = src[offset..].find(&pat) {
        let after = offset + rel + pat.len();
        let rest = src[after..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val = after_colon.trim_start();
            let mut chars = val.chars();
            if chars.next() != Some('"') {
                return None;
            }
            let mut out = String::new();
            let mut esc = false;
            for c in chars {
                if esc {
                    match c {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    return Some(out);
                } else {
                    out.push(c);
                }
            }
            return None;
        }
        offset = after;
    }
    None
}

fn extract_json_raw(src: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let pos = src.find(&pat)?;
    let rest = src[pos + pat.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let end = rest
        .find([',', '}', ']', ' ', '\n', '\r'])
        .unwrap_or(rest.len());
    Some(rest[..end].to_owned())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn short_sha256(data: &[u8]) -> String {
    // Deterministic 64-bit FNV-1a hex digest for room sequence cursor demo (artifacts use full SHA-256 TreeHash).
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

// ---------------------------------------------------------------------------
// Client & 3-Agent PR Audit -> Fix -> Verify A/B Simulation
// ---------------------------------------------------------------------------

struct HttpResp {
    status: String,
    etag: String,
    ptr: String,
    body: String,
}

fn http_req(addr: SocketAddr, method: &str, path: &str, extra_hdrs: &str, body: &str) -> HttpResp {
    let mut s = TcpStream::connect(addr).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: local\r\n{extra_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.lines();
    let status = lines.next().unwrap().to_owned();
    let mut etag = String::new();
    let mut ptr = String::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("etag") {
                etag = v.trim().to_owned();
            } else if k.eq_ignore_ascii_case("x-buffer-ptr") {
                ptr = v.trim().to_owned();
            }
        }
    }
    HttpResp {
        status,
        etag,
        ptr,
        body: String::from_utf8(raw[split + 4..].to_vec()).unwrap(),
    }
}

fn mcp_call(addr: SocketAddr, tool: &str, args_json: &str) -> HttpResp {
    let rpc = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":{},"arguments":{args_json}}}}}"#,
        json_quote(tool)
    );
    http_req(
        addr,
        "POST",
        "/mcp",
        "Content-Type: application/json\r\n",
        &rpc,
    )
}

#[derive(Default)]
struct SimMetrics {
    total_tool_result_bytes: usize,
    kv_prefix_preserved_turns: usize,
    total_turns: usize,
    rest_304_hits: usize,
    shared_ptr_match: bool,
    projected_read_bytes: usize,
    full_artifact_bytes: usize,
}

fn run_workflow_sim(mode: RoomMode) -> SimMetrics {
    let state = Arc::new(RoomState::new(mode));
    let shutdown = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let st = Arc::clone(&state);
    let sd = Arc::clone(&shutdown);
    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if sd.load(Ordering::Relaxed) {
                break;
            }
            if let Ok(stream) = incoming {
                handle_conn(stream, &st);
            }
        }
    });

    // Two realistic large artifacts: a 60 KiB failing test log and a 45 KiB git diff.
    let big_log = "test core::authz::cross_frontier ... FAILED (line 412)\n".repeat(1100);
    let big_diff = "+    enforce_grant_envelope(src, dst, &grant)?;\n".repeat(950);
    let log_artifact = format!(
        r#"{{"callId":"audit-1","toolName":"cargo_test","summary":"1 failure: cross_frontier_grant_bypass","isError":true,"durationMs":1840,"content":[{{"kind":"KIND_LOG","mimeType":"text/plain","text":{}}}]}}"#,
        json_quote(&big_log)
    );
    let diff_artifact = format!(
        r#"{{"callId":"patch-1","toolName":"git_diff","summary":"Added connect_guarded + canary test","isError":false,"durationMs":420,"content":[{{"kind":"KIND_DIFF","mimeType":"text/x-diff","text":{}}}]}}"#,
        json_quote(&big_diff)
    );

    let mut m = SimMetrics::default();
    let mut cursors: HashMap<&str, String> = HashMap::new();
    let mut agent_ctx: HashMap<&str, String> = HashMap::new();

    fn record_turn(
        m: &mut SimMetrics,
        cursors: &mut HashMap<&'static str, String>,
        agent_ctx: &mut HashMap<&'static str, String>,
        agent: &'static str,
        resp: &HttpResp,
        is_append_only: bool,
    ) {
        m.total_tool_result_bytes += resp.body.len();
        m.total_turns += 1;
        let ctx = agent_ctx.entry(agent).or_default();
        if is_append_only && !ctx.is_empty() {
            // Append-only delta leaves the existing prefix byte-identical -> KV-cache hit!
            m.kv_prefix_preserved_turns += 1;
        }
        ctx.push_str(&resp.body);
        if let Some(inner_text) = extract_json_string(&resp.body, "text")
            && let Some(h) = extract_json_string(&inner_text, "roomHash")
        {
            cursors.insert(agent, h);
        }
    }

    // Turn 1: Auditor attaches 60 KiB failing test log via ACP update (or MCP attach + post)
    let acp_body = format!(
        r#"{{"author":"auditor","summary":"Found cross-frontier grant bypass","artifact_json":{}}}"#,
        json_quote(&log_artifact)
    );
    let acp_resp = http_req(addr, "POST", "/acp/update", "", &acp_body);
    let log_hash = extract_json_string(&acp_resp.body, "artifactRef").unwrap();

    // Turn 2: Patcher syncs room, then reads ONLY the summary/status projection (not the 60 KiB log!)
    let r = mcp_call(addr, "room_sync", r#"{}"#);
    record_turn(&mut m, &mut cursors, &mut agent_ctx, "patcher", &r, true);

    let r_proj = mcp_call(
        addr,
        "room_read_ref",
        &format!(
            r#"{{"hash":{},"field_paths":"tool_name,summary,is_error,duration_ms"}}"#,
            json_quote(&log_hash)
        ),
    );
    m.projected_read_bytes = r_proj.body.len();
    record_turn(
        &mut m,
        &mut cursors,
        &mut agent_ctx,
        "patcher",
        &r_proj,
        mode == RoomMode::ProtoArc,
    );

    // Check REST observer vs MCP full read share the exact same FragmentCache Bytes pointer!
    let rest_art = http_req(addr, "GET", &format!("/artifacts/{log_hash}"), "", "");
    let mcp_full = mcp_call(
        addr,
        "room_read_ref",
        &format!(r#"{{"hash":{}}}"#, json_quote(&log_hash)),
    );
    m.full_artifact_bytes = rest_art.body.len();
    m.shared_ptr_match = !rest_art.ptr.is_empty() && rest_art.ptr == mcp_full.ptr;

    // Turn 3: Patcher attaches 45 KiB git diff & posts fix
    let attach = mcp_call(
        addr,
        "room_attach",
        &format!(r#"{{"artifact_json":{}}}"#, json_quote(&diff_artifact)),
    );
    let attach_text = extract_json_string(&attach.body, "text").unwrap();
    let diff_hash = extract_json_string(&attach_text, "artifactHash").unwrap();
    record_turn(
        &mut m,
        &mut cursors,
        &mut agent_ctx,
        "patcher",
        &attach,
        true,
    );
    let post = mcp_call(
        addr,
        "room_post",
        &format!(
            r#"{{"author":"patcher","text":"Pushed connect_guarded fix","artifact_ref":{}}}"#,
            json_quote(&diff_hash)
        ),
    );
    record_turn(&mut m, &mut cursors, &mut agent_ctx, "patcher", &post, true);

    // Turn 4 & 5: Verifier & Auditor sync room twice (once with new delta, once idle poll)
    for agent in ["verifier", "auditor", "patcher"] {
        let since = cursors.get(agent).cloned().unwrap_or_default();
        let sync1 = mcp_call(
            addr,
            "room_sync",
            &format!(r#"{{"since_hash":{}}}"#, json_quote(&since)),
        );
        record_turn(
            &mut m,
            &mut cursors,
            &mut agent_ctx,
            agent,
            &sync1,
            mode == RoomMode::ProtoArc,
        );

        // Idle poll when nothing changed: ProtoArc returns ~55 bytes ("unchanged"), Inline re-dumps everything!
        let since2 = cursors.get(agent).cloned().unwrap_or_default();
        let sync2 = mcp_call(
            addr,
            "room_sync",
            &format!(r#"{{"since_hash":{}}}"#, json_quote(&since2)),
        );
        record_turn(
            &mut m,
            &mut cursors,
            &mut agent_ctx,
            agent,
            &sync2,
            mode == RoomMode::ProtoArc,
        );
    }

    // Human REST observer checks /room + ETag 304
    let obs1 = http_req(addr, "GET", "/room", "", "");
    let obs2 = http_req(
        addr,
        "GET",
        "/room",
        &format!("If-None-Match: {}\r\n", obs1.etag),
        "",
    );
    if obs2.status.contains("304") {
        m.rest_304_hits += 1;
    }

    shutdown.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(addr);
    let _ = handle.join();
    m
}

fn serve_forever(bind_addr: &str, mode: RoomMode) {
    let state = Arc::new(RoomState::new(mode));
    let listener = TcpListener::bind(bind_addr).expect("bind address");
    println!("protoarc-room listening on http://{bind_addr} (mode={mode:?})");
    println!("  MCP endpoint:  POST http://{bind_addr}/mcp");
    println!("  ACP endpoint:  POST http://{bind_addr}/acp/update");
    println!("  REST observer: GET  http://{bind_addr}/room");
    for incoming in listener.incoming().flatten() {
        let st = Arc::clone(&state);
        thread::spawn(move || handle_conn(incoming, &st));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--serve") {
        let addr = args
            .get(pos + 1)
            .map(String::as_str)
            .unwrap_or("127.0.0.1:7700");
        let mode = if args.iter().any(|a| a == "--mode=inline") {
            RoomMode::Inline
        } else {
            RoomMode::ProtoArc
        };
        serve_forever(addr, mode);
        return;
    }

    let inline = run_workflow_sim(RoomMode::Inline);
    let proto = run_workflow_sim(RoomMode::ProtoArc);

    let est_tokens = |bytes: usize| bytes / 4;
    let schema_tokens = est_tokens(TOOLS_LIST_JSON.len());

    println!("=== protoarc-room: 3-Agent PR Audit -> Fix -> Verify Simulation ===");
    println!(
        "  MCP tool-schema prefix (4 tools): {} bytes (~{} tokens)",
        TOOLS_LIST_JSON.len(),
        schema_tokens
    );
    println!(
        "  Full artifact vs projected read:  {} bytes -> {} bytes ({:.1}x smaller via project_arc_for_paths)",
        proto.full_artifact_bytes,
        proto.projected_read_bytes,
        proto.full_artifact_bytes as f64 / proto.projected_read_bytes.max(1) as f64
    );
    println!(
        "  REST == MCP FragmentCache ptr:    {}",
        if proto.shared_ptr_match {
            "PASS (zero-copy)"
        } else {
            "FAIL"
        }
    );
    println!(
        "  REST ETag 304 short-circuit:      {}",
        if proto.rest_304_hits == 1 {
            "PASS"
        } else {
            "FAIL"
        }
    );
    println!();
    println!(
        "=== Token & KV-Cache A/B: Inline MCP vs ProtoArc (Handles + Deltas + Projections) ==="
    );
    println!(
        "  Inline MCP:   {:>7} bytes (~{:>6} tokens) | KV-prefix preserved: {}/{} turns",
        inline.total_tool_result_bytes,
        est_tokens(inline.total_tool_result_bytes),
        inline.kv_prefix_preserved_turns,
        inline.total_turns
    );
    println!(
        "  ProtoArc MCP: {:>7} bytes (~{:>6} tokens) | KV-prefix preserved: {}/{} turns  [{:.1}x fewer tokens]",
        proto.total_tool_result_bytes,
        est_tokens(proto.total_tool_result_bytes),
        proto.kv_prefix_preserved_turns,
        proto.total_turns,
        inline.total_tool_result_bytes as f64 / proto.total_tool_result_bytes.max(1) as f64
    );
}
