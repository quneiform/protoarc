//! Same-process multi-RPC server sharing one immutable `ProtoArc` tree and one
//! `FragmentCache` zero-copy across three live TCP listeners:
//!
//! 1. **REST / HTTP 1.1** (`GET /tool-result`, `Accept: application/json` or
//!    `application/x-protobuf`, strong `ETag: "sha256:<hex>"`, O(1) `If-None-Match` -> `304`)
//! 2. **JSON-RPC 2.0 (MCP-style)** (`POST /rpc`, method `tools/get_result`, sharing the exact
//!    same `CodecId::Json` `Bytes` buffer pointer as REST)
//! 3. **gRPC / Binary Length-Prefixed Protobuf** (5-byte gRPC frame `[0, len_be_u32, wire]`,
//!    sharing the exact same `CodecId::ProtoWire` `Bytes` buffer pointer as REST protobuf)
//!
//! Zero `tokio`, zero `hyper`, zero `serde`. Run with:
//! `cargo run -p protoarc-codec --example multi_rpc_shared_mem`

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Instant;

use buffa_descriptor::DescriptorPool;
use bytes::Bytes;
use protoarc_codec::{
    CodecId, FragmentCache, json_schema_to_descriptor_pool, json_to_protoarc, protoarc_to_json,
};
use protoarc_tree::{
    EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue, PathStep, ProtoArc, RedactionMode, Scalar,
    Sha256Alg, TreeHash,
};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SharingMode {
    Shared,
    Unshared,
}

/// Shared immutable state held in one process and read concurrently by all three RPC servers.
struct SharedState {
    pool: DescriptorPool,
    msg_name: &'static str,
    mode: SharingMode,
    current: RwLock<(ProtoArc, TreeHash, String)>,
    cache: FragmentCache,
    bytes_allocated: AtomicUsize,
}

impl SharedState {
    fn new(arc: ProtoArc, mode: SharingMode) -> Self {
        let pool = json_schema_to_descriptor_pool("mcp.v1", "ToolResult", MCP_TOOL_RESULT_SCHEMA)
            .expect("compile schema");
        let hash = arc.root_hash(&Sha256Alg::default()).expect("root_hash");
        let etag = format!("\"sha256:{}\"", hex_encode(hash.as_bytes()));
        Self {
            pool,
            msg_name: "mcp.v1.ToolResult",
            mode,
            current: RwLock::new((arc, hash, etag)),
            cache: FragmentCache::new(64),
            bytes_allocated: AtomicUsize::new(0),
        }
    }

    fn snapshot(&self) -> (ProtoArc, TreeHash, String) {
        self.current.read().unwrap().clone()
    }

    fn publish_fork(&self, next: ProtoArc) -> (TreeHash, String) {
        let hash = next.root_hash(&Sha256Alg::default()).expect("root_hash");
        let etag = format!("\"sha256:{}\"", hex_encode(hash.as_bytes()));
        *self.current.write().unwrap() = (next, hash, etag.clone());
        (hash, etag)
    }

    fn reset_alloc_counter(&self) {
        self.bytes_allocated.store(0, Ordering::Relaxed);
    }

    fn allocated_bytes(&self) -> usize {
        self.bytes_allocated.load(Ordering::Relaxed)
    }

    fn get_json(&self, arc: &ProtoArc) -> Bytes {
        let desc = self.pool.message_by_name(self.msg_name).unwrap();
        match self.mode {
            SharingMode::Shared => {
                let hash = arc.root_hash(&Sha256Alg::default()).expect("root_hash");
                self.cache
                    .get_or_encode(hash, CodecId::Json, || {
                        let json = protoarc_to_json(arc, &self.pool, desc)?;
                        self.bytes_allocated
                            .fetch_add(json.len(), Ordering::Relaxed);
                        Ok(json)
                    })
                    .expect("json")
            }
            SharingMode::Unshared => {
                let out = protoarc_to_json(arc, &self.pool, desc).expect("json");
                self.bytes_allocated.fetch_add(out.len(), Ordering::Relaxed);
                out
            }
        }
    }

    fn get_proto_wire(&self, arc: &ProtoArc, hash: TreeHash) -> Bytes {
        let desc = self.pool.message_by_name(self.msg_name).unwrap();
        match self.mode {
            SharingMode::Shared => self
                .cache
                .get_or_encode(hash, CodecId::ProtoWire, || {
                    let wire = arc
                        .to_wire_with_scheme(&ExactScheme, &self.pool, desc)
                        .expect("encode wire");
                    self.bytes_allocated
                        .fetch_add(wire.len(), Ordering::Relaxed);
                    Ok(Bytes::from(wire))
                })
                .expect("cache wire"),
            SharingMode::Unshared => {
                let wire = arc
                    .to_wire_with_scheme(&ExactScheme, &self.pool, desc)
                    .expect("encode wire");
                self.bytes_allocated
                    .fetch_add(wire.len(), Ordering::Relaxed);
                Bytes::from(wire)
            }
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

// ---------------------------------------------------------------------------
// Server 1: HTTP/1.1 REST (JSON & Protobuf negotiation + ETag / 304)
// ---------------------------------------------------------------------------

fn handle_rest_conn(mut stream: TcpStream, state: &SharedState) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let mut accept = String::from("application/json");
    let mut if_none_match: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("accept") {
                accept = v.trim().to_owned();
            } else if k.eq_ignore_ascii_case("if-none-match") {
                if_none_match = Some(v.trim().to_owned());
            }
        }
    }

    let (arc, hash, etag) = state.snapshot();

    // O(1) ETag short-circuit BEFORE touching ProtoNode or FragmentCache.
    if if_none_match.as_deref() == Some(etag.as_str()) {
        let resp = format!(
            "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    let (ctype, body) = if accept.contains("application/x-protobuf") {
        ("application/x-protobuf", state.get_proto_wire(&arc, hash))
    } else {
        ("application/json", state.get_json(&arc))
    };

    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nETag: {etag}\r\nX-Buffer-Ptr: {:p}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.as_ptr(),
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&body);
}

// ---------------------------------------------------------------------------
// Server 2: JSON-RPC 2.0 (MCP-style POST /rpc sharing CodecId::Json Bytes)
// ---------------------------------------------------------------------------

fn handle_jsonrpc_conn(mut stream: TcpStream, state: &SharedState) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut req_body = vec![0u8; content_len];
    let _ = reader.read_exact(&mut req_body);

    let (arc, _, etag) = state.snapshot();
    // Exact same cached `Bytes` buffer pointer as REST!
    let payload = state.get_json(&arc);

    let prefix = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":";
    let suffix = b"}";
    let total_len = prefix.len() + payload.len() + suffix.len();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nX-Buffer-Ptr: {:p}\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n",
        payload.as_ptr(),
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(prefix);
    let _ = stream.write_all(&payload);
    let _ = stream.write_all(suffix);
}

// ---------------------------------------------------------------------------
// Server 3: gRPC-style 5-byte length-prefixed binary protobuf frame
// ---------------------------------------------------------------------------

fn handle_grpc_conn(mut stream: TcpStream, state: &SharedState) {
    // Read 1-byte request trigger (dummy unary call).
    let mut req = [0u8; 1];
    let _ = stream.read_exact(&mut req);

    let (arc, hash, _) = state.snapshot();
    // Exact same cached `Bytes` buffer pointer as REST `application/x-protobuf`!
    let wire = state.get_proto_wire(&arc, hash);

    // Frame: 8-byte pointer tag (for demo inspection) + standard 5-byte gRPC frame
    // [compressed=0u8, len_be_u32] + wire bytes.
    let ptr_addr = wire.as_ptr() as usize as u64;
    let mut frame_hdr = [0u8; 13];
    frame_hdr[0..8].copy_from_slice(&ptr_addr.to_be_bytes());
    frame_hdr[8] = 0; // uncompressed
    frame_hdr[9..13].copy_from_slice(&(wire.len() as u32).to_be_bytes());
    let _ = stream.write_all(&frame_hdr);
    let _ = stream.write_all(&wire);
}

fn spawn_listener(
    state: Arc<SharedState>,
    shutdown: Arc<AtomicBool>,
    handler: fn(TcpStream, &SharedState),
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            if let Ok(stream) = incoming {
                handler(stream, &state);
            }
        }
    });
    (addr, handle)
}

fn stop_listener(addr: SocketAddr, handle: thread::JoinHandle<()>) {
    let _ = TcpStream::connect(addr);
    let _ = handle.join();
}

// ---------------------------------------------------------------------------
// Minimal HTTP / gRPC test clients
// ---------------------------------------------------------------------------

struct HttpResponse {
    status: String,
    etag: String,
    buffer_ptr: String,
    body: Vec<u8>,
}

fn http_call(addr: SocketAddr, request: &str) -> HttpResponse {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.lines();
    let status = lines.next().unwrap().to_owned();
    let mut etag = String::new();
    let mut buffer_ptr = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("etag") {
                etag = v.trim().to_owned();
            } else if k.eq_ignore_ascii_case("x-buffer-ptr") {
                buffer_ptr = v.trim().to_owned();
            }
        }
    }
    HttpResponse {
        status,
        etag,
        buffer_ptr,
        body: raw[split + 4..].to_vec(),
    }
}

fn grpc_call(addr: SocketAddr) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(&[1u8]).unwrap();
    let mut hdr = [0u8; 13];
    s.read_exact(&mut hdr).unwrap();
    let ptr_val = u64::from_be_bytes(hdr[0..8].try_into().unwrap());
    assert_eq!(hdr[8], 0, "gRPC compressed flag must be 0");
    let len = u32::from_be_bytes(hdr[9..13].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).unwrap();
    (format!("0x{ptr_val:x}"), payload)
}

fn main() {
    let pool = json_schema_to_descriptor_pool("mcp.v1", "ToolResult", MCP_TOOL_RESULT_SCHEMA)
        .expect("pool");
    let desc = pool.message_by_name("mcp.v1.ToolResult").unwrap();

    let big_text = "protoarc-zero-copy-".repeat(6500); // ~123 KiB
    let initial_json = format!(
        r#"{{"callId":"call-42","toolName":"code_search","isError":false,"durationMs":12,"content":[{{"kind":"KIND_TEXT","mimeType":"text/plain","text":"{big_text}"}}],"meta":{{"region":"us-west"}}}}"#
    );
    let initial_arc =
        json_to_protoarc(&pool, desc, initial_json.as_bytes(), RedactionMode::None).unwrap();
    let state = Arc::new(SharedState::new(initial_arc, SharingMode::Shared));
    let shutdown = Arc::new(AtomicBool::new(false));

    let (rest_addr, h_rest) =
        spawn_listener(Arc::clone(&state), Arc::clone(&shutdown), handle_rest_conn);
    let (jsonrpc_addr, h_jrpc) = spawn_listener(
        Arc::clone(&state),
        Arc::clone(&shutdown),
        handle_jsonrpc_conn,
    );
    let (grpc_addr, h_grpc) =
        spawn_listener(Arc::clone(&state), Arc::clone(&shutdown), handle_grpc_conn);

    println!("Multi-RPC same-process server listening:");
    println!("  REST (HTTP/1.1): {rest_addr}");
    println!("  JSON-RPC 2.0:    {jsonrpc_addr}");
    println!("  gRPC binary:     {grpc_addr}");

    // 1. REST JSON (cold encode -> populates FragmentCache)
    let t0 = Instant::now();
    let rest_json = http_call(
        rest_addr,
        "GET /tool-result HTTP/1.1\r\nHost: local\r\nAccept: application/json\r\n\r\n",
    );
    let cold_us = t0.elapsed().as_micros();
    assert!(rest_json.status.contains("200 OK"));

    // 2. JSON-RPC 2.0 -> reuses the EXACT same cached JSON `Bytes` buffer pointer!
    let rpc_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/get_result"}"#;
    let jsonrpc = http_call(
        jsonrpc_addr,
        &format!(
            "POST /rpc HTTP/1.1\r\nHost: local\r\nContent-Length: {}\r\n\r\n{rpc_body}",
            rpc_body.len()
        ),
    );
    assert!(jsonrpc.status.contains("200 OK"));
    assert_eq!(
        rest_json.buffer_ptr, jsonrpc.buffer_ptr,
        "REST JSON and JSON-RPC 2.0 must share identical cached Bytes pointer"
    );

    // 3. REST ETag 304 Not Modified (0 bytes transferred!)
    let not_mod = http_call(
        rest_addr,
        &format!(
            "GET /tool-result HTTP/1.1\r\nHost: local\r\nIf-None-Match: {}\r\n\r\n",
            rest_json.etag
        ),
    );
    assert!(not_mod.status.contains("304 Not Modified"));
    assert!(not_mod.body.is_empty());

    // 4. REST Protobuf vs gRPC binary -> share the EXACT same cached ProtoWire `Bytes` pointer!
    let rest_proto = http_call(
        rest_addr,
        "GET /tool-result HTTP/1.1\r\nHost: local\r\nAccept: application/x-protobuf\r\n\r\n",
    );
    let (grpc_ptr, grpc_wire) = grpc_call(grpc_addr);
    assert_eq!(
        rest_proto.buffer_ptr, grpc_ptr,
        "REST protobuf and gRPC must share identical cached Bytes pointer"
    );
    assert_eq!(rest_proto.body, grpc_wire);

    // 5. CoW fork: bump `duration_ms` while keeping the 123 KiB `content` Arc-shared!
    let duration_field = desc
        .field_by_name("duration_ms")
        .expect("duration_ms field")
        .number();
    let content_field = desc
        .field_by_name("content")
        .expect("content field")
        .number();
    let (old_arc, old_hash, old_etag) = state.snapshot();
    let diff = FieldDiff::new(vec![FieldEdit {
        path: FieldPath::new(vec![PathStep::field(duration_field)]),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(99))),
    }]);
    let forked_arc = old_arc.fork(&diff).unwrap();
    // Prove the 123 KiB `content` field is Arc-pointer-identical across the fork!
    let (FieldValue::Repeated(old_c), FieldValue::Repeated(new_c)) = (
        old_arc.root().fields().get(&content_field).unwrap(),
        forked_arc.root().fields().get(&content_field).unwrap(),
    ) else {
        panic!("expected repeated content field #{content_field}");
    };
    assert!(
        Arc::ptr_eq(old_c, new_c),
        "untouched 123 KiB content subtree must stay Arc-shared across CoW fork"
    );

    let (new_hash, new_etag) = state.publish_fork(forked_arc);
    assert_ne!(old_hash, new_hash);

    // Old ETag now misses (200 OK with new ETag); new ETag hits (304 Not Modified).
    let after_fork = http_call(
        rest_addr,
        &format!("GET /tool-result HTTP/1.1\r\nHost: local\r\nIf-None-Match: {old_etag}\r\n\r\n"),
    );
    assert!(after_fork.status.contains("200 OK"));
    assert_eq!(after_fork.etag, new_etag);

    let after_fork_304 = http_call(
        rest_addr,
        &format!("GET /tool-result HTTP/1.1\r\nHost: local\r\nIf-None-Match: {new_etag}\r\n\r\n"),
    );
    assert!(after_fork_304.status.contains("304 Not Modified"));

    // 6. Side-by-side comparison: Shared (ProtoArc + FragmentCache) vs Unshared (re-encode per call).
    const N: usize = 100;
    let unshared_state = Arc::new(SharedState::new(state.snapshot().0, SharingMode::Unshared));
    let unshared_shutdown = Arc::new(AtomicBool::new(false));
    let (u_jrpc_addr, h_ujrpc) = spawn_listener(
        Arc::clone(&unshared_state),
        Arc::clone(&unshared_shutdown),
        handle_jsonrpc_conn,
    );
    let (u_grpc_addr, h_ugrpc) = spawn_listener(
        Arc::clone(&unshared_state),
        Arc::clone(&unshared_shutdown),
        handle_grpc_conn,
    );

    // Warm the shared cache once after the CoW fork so we measure steady-state fan-out.
    let rpc_req = format!(
        "POST /rpc HTTP/1.1\r\nHost: local\r\nContent-Length: {}\r\n\r\n{rpc_body}",
        rpc_body.len()
    );
    let _ = http_call(jsonrpc_addr, &rpc_req);
    let _ = grpc_call(grpc_addr);
    state.reset_alloc_counter();
    unshared_state.reset_alloc_counter();

    // 6a. MCP JSON-RPC 2.0 over localhost TCP (100x reads)
    let t_s_mcp = Instant::now();
    let mut shared_mcp_ptrs = HashSet::new();
    for _ in 0..N {
        let r = http_call(jsonrpc_addr, &rpc_req);
        shared_mcp_ptrs.insert(r.buffer_ptr);
    }
    let s_mcp_ms = t_s_mcp.elapsed().as_secs_f64() * 1000.0;
    let s_mcp_alloc = state.allocated_bytes();

    let t_u_mcp = Instant::now();
    let mut unshared_mcp_ptrs = HashSet::new();
    for _ in 0..N {
        let r = http_call(u_jrpc_addr, &rpc_req);
        unshared_mcp_ptrs.insert(r.buffer_ptr);
    }
    let u_mcp_ms = t_u_mcp.elapsed().as_secs_f64() * 1000.0;
    let u_mcp_alloc = unshared_state.allocated_bytes();

    // 6b. MCP JSON-RPC handler-only (in-process encode cost, no TCP overhead, 200x)
    const H: usize = 200;
    let (cur_arc, _, _) = state.snapshot();
    let t_s_enc = Instant::now();
    let mut keep_shared = Vec::with_capacity(H);
    for _ in 0..H {
        keep_shared.push(state.get_json(&cur_arc));
    }
    let s_enc_us = t_s_enc.elapsed().as_micros();
    let s_unique_live: HashSet<usize> = keep_shared.iter().map(|b| b.as_ptr() as usize).collect();

    let t_u_enc = Instant::now();
    let mut keep_unshared = Vec::with_capacity(H);
    for _ in 0..H {
        keep_unshared.push(unshared_state.get_json(&cur_arc));
    }
    let u_enc_us = t_u_enc.elapsed().as_micros();
    let u_unique_live: HashSet<usize> = keep_unshared.iter().map(|b| b.as_ptr() as usize).collect();
    drop(keep_shared);
    drop(keep_unshared);

    // 6c. gRPC binary over localhost TCP (100x reads)
    state.reset_alloc_counter();
    unshared_state.reset_alloc_counter();
    let t_s_grpc = Instant::now();
    let mut shared_grpc_ptrs = HashSet::new();
    for _ in 0..N {
        let (p, _) = grpc_call(grpc_addr);
        shared_grpc_ptrs.insert(p);
    }
    let s_grpc_ms = t_s_grpc.elapsed().as_secs_f64() * 1000.0;
    let s_grpc_alloc = state.allocated_bytes();

    let t_u_grpc = Instant::now();
    let mut unshared_grpc_ptrs = HashSet::new();
    for _ in 0..N {
        let (p, _) = grpc_call(u_grpc_addr);
        unshared_grpc_ptrs.insert(p);
    }
    let u_grpc_ms = t_u_grpc.elapsed().as_secs_f64() * 1000.0;
    let u_grpc_alloc = unshared_state.allocated_bytes();

    // 6d. Metadata update (200x duration_ms bumps): CoW fork vs full JSON re-parse/deep-copy
    let t_cow = Instant::now();
    let mut forks = Vec::with_capacity(H);
    for i in 0..H {
        let d = FieldDiff::new(vec![FieldEdit {
            path: FieldPath::new(vec![PathStep::field(duration_field)]),
            op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(100 + i as i64))),
        }]);
        forks.push(cur_arc.fork(&d).unwrap());
    }
    let cow_us = t_cow.elapsed().as_micros();
    // All 200 forks still share the exact same 123 KiB content Arc!
    let FieldValue::Repeated(first_content) = forks[0].root().fields().get(&content_field).unwrap()
    else {
        unreachable!()
    };
    assert!(
        forks
            .iter()
            .all(|f| match f.root().fields().get(&content_field).unwrap() {
                FieldValue::Repeated(r) => Arc::ptr_eq(first_content, r),
                _ => unreachable!(),
            })
    );
    drop(forks);

    let t_deep = Instant::now();
    let mut deep_copies = Vec::with_capacity(H);
    for i in 0..H {
        let updated = format!(
            r#"{{"callId":"call-42","toolName":"code_search","isError":false,"durationMs":{},"content":[{{"kind":"KIND_TEXT","mimeType":"text/plain","text":"{big_text}"}}],"meta":{{"region":"us-west"}}}}"#,
            100 + i
        );
        deep_copies
            .push(json_to_protoarc(&pool, desc, updated.as_bytes(), RedactionMode::None).unwrap());
    }
    let deep_us = t_deep.elapsed().as_micros();
    drop(deep_copies);

    println!("\nVerified same-process zero-copy sharing:");
    println!(
        "  JSON ptr shared (REST == JSON-RPC):     {} ({} bytes, cold = {cold_us} us)",
        rest_json.buffer_ptr,
        rest_json.body.len()
    );
    println!(
        "  ProtoWire ptr shared (REST == gRPC):    {} ({} bytes)",
        rest_proto.buffer_ptr,
        grpc_wire.len()
    );
    println!("  ETag 304 short-circuit:                 PASS (0 payload bytes)");
    println!(
        "  CoW fork 123 KiB subtree Arc::ptr_eq:   PASS (ETag rotated {old_etag} -> {new_etag})"
    );

    println!("\n=== A/B Comparison: Shared (ProtoArc + FragmentCache) vs Unshared (Re-encode) ===");
    println!(
        "  MCP JSON-RPC ({N}x TCP reads):   Shared = {s_mcp_ms:6.2} ms (alloc {:>6} KiB, {} unique ptr)  |  Unshared = {u_mcp_ms:6.2} ms (alloc {:>6} KiB)  [{:.2}x faster]",
        s_mcp_alloc / 1024,
        shared_mcp_ptrs.len(),
        u_mcp_alloc / 1024,
        u_mcp_ms / s_mcp_ms.max(0.001)
    );
    println!(
        "  MCP JSON-RPC ({H}x in-proc):     Shared = {s_enc_us:>6} us ({} live buf, ~0.12 MiB RAM)      |  Unshared = {u_enc_us:>6} us ({} live bufs, ~{:.1} MiB RAM)  [{:.1}x faster]",
        s_unique_live.len(),
        u_unique_live.len(),
        (u_unique_live.len() * rest_json.body.len()) as f64 / (1024.0 * 1024.0),
        u_enc_us as f64 / s_enc_us.max(1) as f64
    );
    println!(
        "  gRPC binary  ({N}x TCP reads):   Shared = {s_grpc_ms:6.2} ms (alloc {:>6} KiB, {} unique ptr)  |  Unshared = {u_grpc_ms:6.2} ms (alloc {:>6} KiB)  [{:.2}x faster]",
        s_grpc_alloc / 1024,
        shared_grpc_ptrs.len(),
        u_grpc_alloc / 1024,
        u_grpc_ms / s_grpc_ms.max(0.001)
    );
    println!(
        "  Metadata bump ({H}x updates):    CoW    = {cow_us:>6} us (1 shared 123 KiB content Arc)    |  DeepCopy = {deep_us:>6} us ({H} separate 123 KiB copies)  [{:.1}x faster]",
        deep_us as f64 / cow_us.max(1) as f64
    );

    unshared_shutdown.store(true, Ordering::Relaxed);
    stop_listener(u_jrpc_addr, h_ujrpc);
    stop_listener(u_grpc_addr, h_ugrpc);
    shutdown.store(true, Ordering::Relaxed);
    stop_listener(rest_addr, h_rest);
    stop_listener(jsonrpc_addr, h_jrpc);
    stop_listener(grpc_addr, h_grpc);
}
