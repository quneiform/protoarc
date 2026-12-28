// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end integration tests for ProtoArc 0.9 Track 4:
//! `RemoteBlockStore`, `HttpCasTransport`, singleflight coalescing, batched `get_many`,
//! fail-closed digest verification, and chunked-transfer streaming closure prefetch.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use protoarc_rule::{AlgorithmId, MapKey, MapScheme, RedactionMode, Scalar, Sha256Alg, TreeHash};
use protoarc_tree::{
    BlockStore, ChunkTreeConfig, FieldPath, FieldValue, HttpCasConfig, HttpCasTransport, MemStore,
    MerkleMap, NodeRef, PathStep, ProtoArc, ProtoNode, ProtoTree, RegionMask, RemoteBlockStore,
    RemoteBlockStoreConfig, RemoteTransportError, StoreBackedTree, decode_batch_request,
    encode_batch_response, encode_closure_frame, hydrate_region,
};

struct MockCasServer {
    base_url: String,
    blocks: Arc<Mutex<BTreeMap<TreeHash, Bytes>>>,
    tamper_next_get: Arc<AtomicBool>,
    delay_ms: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockCasServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().unwrap();
        let blocks: Arc<Mutex<BTreeMap<TreeHash, Bytes>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let tamper_next_get = Arc::new(AtomicBool::new(false));
        let delay_ms = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let b = Arc::clone(&blocks);
        let t = Arc::clone(&tamper_next_get);
        let d = Arc::clone(&delay_ms);
        let reqs = Arc::clone(&requests);
        let s = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let b = Arc::clone(&b);
                        let t = Arc::clone(&t);
                        let d = Arc::clone(&d);
                        let reqs = Arc::clone(&reqs);
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            handle_connection(stream, &b, &t, &d, &reqs);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url: format!("http://{addr}/v1"),
            blocks,
            tamper_next_get,
            delay_ms,
            requests,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockCasServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn parse_hash_segments(alg_str: &str, hex: &str) -> Option<TreeHash> {
    let alg = AlgorithmId::from_u8(alg_str.parse::<u8>().ok()?).ok()?;
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(TreeHash::with_algorithm_id(alg, bytes))
}

fn handle_connection(
    stream: std::net::TcpStream,
    blocks: &Mutex<BTreeMap<TreeHash, Bytes>>,
    tamper_next_get: &AtomicBool,
    delay_ms: &AtomicUsize,
    requests: &AtomicUsize,
) {
    requests.fetch_add(1, Ordering::Relaxed);
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut stream = stream;

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }

    let sleep_ms = delay_ms.load(Ordering::Relaxed);
    if sleep_ms > 0 {
        thread::sleep(Duration::from_millis(sleep_ms as u64));
    }

    if method == "POST" && path == "/v1/blocks/batch" {
        let keys = decode_batch_request(&body).unwrap();
        let guard = blocks.lock().unwrap();
        let found: Vec<Option<Bytes>> = keys.iter().map(|k| guard.get(k).cloned()).collect();
        let resp = encode_batch_response(&found);
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp.len()
        );
        let _ = stream.write_all(&resp);
        return;
    }

    if let Some(rest) = path.strip_prefix("/v1/blocks/")
        && let Some((alg_s, hex)) = rest.split_once('/')
        && let Some(hash) = parse_hash_segments(alg_s, hex)
    {
        if method == "PUT" {
            blocks.lock().unwrap().insert(hash, Bytes::from(body));
            let _ = write!(
                stream,
                "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            return;
        }
        if method == "GET" {
            if let Some(mut payload) = blocks.lock().unwrap().get(&hash).cloned() {
                if tamper_next_get.swap(false, Ordering::SeqCst) {
                    let mut bad = payload.to_vec();
                    *bad.last_mut().unwrap() ^= 0xFF;
                    payload = Bytes::from(bad);
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(&payload);
            } else {
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
            return;
        }
    }

    if method == "GET"
        && let Some(rest) = path.strip_prefix("/v1/closures/")
        && let Some((alg_s, hex)) = rest.split_once('/')
        && let Some(_root) = parse_hash_segments(alg_s, hex)
    {
        // Stream every stored block using HTTP/1.1 Transfer-Encoding: chunked.
        let snapshot: Vec<(TreeHash, Bytes)> = blocks
            .lock()
            .unwrap()
            .iter()
            .map(|(&h, b)| (h, b.clone()))
            .collect();
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        for (h, b) in snapshot {
            let mut frame = Vec::with_capacity(37 + b.len());
            encode_closure_frame(&h, &b, &mut frame);
            let _ = write!(stream, "{:x}\r\n", frame.len());
            let _ = stream.write_all(&frame);
            let _ = stream.write_all(b"\r\n");
        }
        let _ = stream.write_all(b"0\r\n\r\n");
        return;
    }

    let _ = write!(
        stream,
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
}

fn build_test_arc(cfg: ChunkTreeConfig) -> ProtoArc {
    let mut entries = MerkleMap::empty();
    for i in 0..20u64 {
        let leaf = ProtoNode::with_chunk_config(
            protoarc_rule::NodeKind::Message,
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::Scalar(Scalar::Uint64(i * 10))),
                (2, FieldValue::Bytes(Bytes::from(vec![i as u8; 256]))),
            ]),
            Vec::new(),
            cfg,
        )
        .unwrap();
        entries = entries
            .insert(
                MapKey::Uint(i),
                FieldValue::Message(NodeRef::Hot(Arc::new(leaf))),
            )
            .unwrap();
    }
    ProtoArc::from_node(Arc::new(
        ProtoNode::with_config_and_scheme(
            protoarc_rule::NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 8 },
            BTreeMap::from([(1, FieldValue::MerkleMap(Arc::new(entries)))]),
            Vec::new(),
            cfg,
        )
        .unwrap(),
    ))
}

#[test]
fn http_cas_transport_write_through_batch_singleflight_tamper_and_chunked_streaming() {
    let server = MockCasServer::start();
    let cfg = ChunkTreeConfig::new(64, 64, 4).unwrap();
    let arc = build_test_arc(cfg);

    // 1. Write-through dehydrate to remote HTTP CAS.
    let writer_transport = HttpCasTransport::from_config(
        HttpCasConfig::new(&server.base_url).with_header("X-Test-Client", "protoarc-09"),
    )
    .unwrap();
    let writer_store = RemoteBlockStore::with_shards(
        writer_transport,
        8,
        RemoteBlockStoreConfig {
            write_through: true,
            ..Default::default()
        },
    );
    let root = arc.dehydrate(&writer_store).unwrap();
    let all_hashes: Vec<TreeHash> = server.blocks.lock().unwrap().keys().copied().collect();
    assert!(all_hashes.len() >= 25);
    assert_eq!(
        writer_store.stats().remote_writes as usize,
        all_hashes.len()
    );

    // 2. Cold StoreBackedTree read hydrates only touched path; second read is 100% local cache hit.
    let reader_store = Arc::new(RemoteBlockStore::with_shards(
        HttpCasTransport::new(&server.base_url).unwrap(),
        16,
        RemoteBlockStoreConfig::default(),
    ));
    let decode_opts = protoarc_tree::DecodeOptions::untrusted()
        .with_map_scheme(MapScheme::Radix16V1 { threshold: 8 });
    let tree = StoreBackedTree::new(
        root,
        Arc::clone(&reader_store),
        decode_opts,
        cfg,
        RedactionMode::None,
    );
    let key_path = FieldPath::new(vec![PathStep::key(1, MapKey::Uint(7)), PathStep::field(1)]);
    let v = tree.get(&key_path).unwrap().unwrap();
    assert_eq!(v.as_scalar(), Some(Scalar::Uint64(70)));
    let fetches_after_cold = reader_store.stats().remote_fetches;
    assert!(fetches_after_cold > 0);
    assert!(
        (fetches_after_cold as usize) < all_hashes.len(),
        "sparse cold read must not fetch untouched subtrees"
    );

    let v_warm = tree.get(&key_path).unwrap().unwrap();
    assert_eq!(v_warm.as_scalar(), Some(Scalar::Uint64(70)));
    assert_eq!(reader_store.stats().remote_fetches, fetches_after_cold);
    assert!(reader_store.stats().local_hits > 0);

    // 3. Batched get_many fetches 12 cold blocks in a single HTTP POST /blocks/batch round-trip.
    let batch_store = RemoteBlockStore::with_shards(
        HttpCasTransport::new(&server.base_url).unwrap(),
        8,
        RemoteBlockStoreConfig {
            max_batch_size: 32,
            ..Default::default()
        },
    );
    let subset = &all_hashes[..12];
    let reqs_before = server.requests.load(Ordering::Relaxed);
    let fetched = batch_store.get_many(subset).unwrap();
    assert_eq!(fetched.len(), 12);
    assert!(fetched.iter().all(Option::is_some));
    assert_eq!(
        server.requests.load(Ordering::Relaxed) - reqs_before,
        1,
        "12 cold misses must coalesce into 1 batched HTTP POST"
    );
    assert_eq!(batch_store.stats().remote_batches, 1);

    // 4. Concurrent singleflight coalescing across 8 threads for one cold block.
    server.delay_ms.store(30, Ordering::Relaxed);
    let sf_store = Arc::new(RemoteBlockStore::new(
        HttpCasTransport::new(&server.base_url).unwrap(),
    ));
    let target = all_hashes[0];
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let st = Arc::clone(&sf_store);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            st.get(&target).unwrap().unwrap()
        }));
    }
    let bufs: Vec<Bytes> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    for b in &bufs[1..] {
        assert_eq!(
            b.as_ptr(),
            bufs[0].as_ptr(),
            "coalesced readers share Bytes"
        );
    }
    assert_eq!(sf_store.stats().remote_fetches, 1);
    assert!(sf_store.stats().singleflight_coalesced >= 1);
    server.delay_ms.store(0, Ordering::Relaxed);

    // 5. Fail-closed tamper rejection: corrupted remote block is rejected and never cached!
    let tamper_store = RemoteBlockStore::new(HttpCasTransport::new(&server.base_url).unwrap());
    server.tamper_next_get.store(true, Ordering::SeqCst);
    let err = tamper_store
        .get(&root)
        .expect_err("tampered remote block must fail digest verification");
    assert!(
        err.downcast_ref::<RemoteTransportError>()
            .is_some_and(|e| matches!(e, RemoteTransportError::DigestMismatch { .. }))
    );
    assert_eq!(tamper_store.stats().digest_mismatches, 1);
    assert!(!tamper_store.local_cache().contains(&root).unwrap());
    // Subsequent clean fetch succeeds.
    assert!(tamper_store.get(&root).unwrap().is_some());

    // 6. Streaming closure prefetch over HTTP/1.1 Transfer-Encoding: chunked populates local cache
    //    in 1 request so full hydration requires 0 further network calls!
    let stream_store = RemoteBlockStore::with_shards(
        HttpCasTransport::new(&server.base_url).unwrap(),
        8,
        RemoteBlockStoreConfig::default(),
    );
    let reqs_before_stream = server.requests.load(Ordering::Relaxed);
    let prefetched = stream_store.prefetch_closure(root).unwrap();
    assert_eq!(prefetched, all_hashes.len());
    assert_eq!(
        server.requests.load(Ordering::Relaxed) - reqs_before_stream,
        1
    );

    let reqs_after_stream = server.requests.load(Ordering::Relaxed);
    let cold = ProtoArc::from_cold_with_alg_and_config(
        root,
        &Sha256Alg::new(),
        &stream_store,
        &decode_opts,
        cfg,
        RedactionMode::None,
    )
    .unwrap();
    let hydrated = hydrate_region(&cold, &RegionMask::all(), &stream_store).unwrap();
    assert_eq!(hydrated.tree_hash(), root);
    assert_eq!(
        server.requests.load(Ordering::Relaxed),
        reqs_after_stream,
        "full hydration after streaming closure prefetch must make 0 additional HTTP requests"
    );

    // Keep unused import check clean (MemStore verified via RemoteBlockStore::new).
    let _ = MemStore::new();
}
