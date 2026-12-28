// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Streaming and batched remote cold-block transport (`RemoteBlockTransport`,
//! [`RemoteBlockStore`], and zero-dependency HTTP/1.1 [`HttpCasTransport`]).
//!
//! Fronts any remote content-addressed object store or HTTP CAS gateway with a local
//! [`BlockStore`] (typically [`ShardedBlockStore<MemStore>`](crate::ShardedBlockStore) or
//! [`CachedBlockStore`](crate::CachedBlockStore)), adding:
//!
//! - **Fail-closed digest verification on every fetch:** tampered remote blocks are rejected
//!   before they ever enter the local cache.
//! - **Per-hash singleflight deduplication:** concurrent reads for the same cold [`TreeHash`]
//!   coalesce onto one in-flight remote fetch and share the resulting zero-copy [`Bytes`] buffer.
//! - **Batched multi-block fetches (`get_many`)** and **streaming closure prefetch
//!   (`prefetch_closure`)** over compact binary framing (supporting HTTP/1.1 `Content-Length`
//!   and `Transfer-Encoding: chunked`).

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use bytes::Bytes;
use protoarc_rule::{AlgorithmId, TreeHash};
use thiserror::Error;

use crate::provider::{BlockReader, verify_block_digest};
use crate::store::{BlockStore, DEFAULT_SHARD_COUNT, MemStore, ShardedBlockStore, StoreError};

/// Default maximum number of missing block hashes fetched in one remote batch request.
pub const DEFAULT_REMOTE_BATCH_SIZE: usize = 64;

/// Errors returned by [`RemoteBlockTransport`], [`RemoteBlockStore`], and [`HttpCasTransport`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum RemoteTransportError {
    #[error("invalid remote CAS endpoint URL `{url}`: {reason}")]
    InvalidEndpoint { url: String, reason: &'static str },
    #[error("remote CAS I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("remote CAS HTTP status {status}: {detail}")]
    HttpStatus { status: u16, detail: String },
    #[error("malformed remote CAS response: {0}")]
    MalformedResponse(String),
    #[error("remote CAS transport is read-only")]
    ReadOnly,
    #[error("remote block {hash} failed digest verification: {reason}")]
    DigestMismatch { hash: TreeHash, reason: String },
    #[error("remote CAS internal lock poisoned")]
    Poisoned,
}

/// Pluggable remote cold-block transport for content-addressed ProtoArc blocks.
pub trait RemoteBlockTransport: Send + Sync {
    /// Fetch a single cold block by [`TreeHash`], returning `Ok(None)` when absent.
    fn fetch_block(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError>;

    /// Fetch a batch of cold blocks in caller order. Implementations with native multi-get
    /// or pipelining should override this to amortize round-trip latency.
    fn fetch_blocks(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        let mut out = Vec::with_capacity(hashes.len());
        for h in hashes {
            out.push(self.fetch_block(h)?);
        }
        Ok(out)
    }

    /// Push one or more content-addressed blocks to the remote CAS (optional write-through).
    fn push_blocks(&self, _blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
        Err(Box::new(RemoteTransportError::ReadOnly))
    }

    /// Stream blocks belonging to the reachable DAG closure rooted at `root`, invoking `sink`
    /// for each received `(hash, bytes)` frame. Returns the number of blocks streamed.
    ///
    /// Default implementation fetches just the root block if present; streaming transports
    /// (such as [`HttpCasTransport`]) override this to stream server-pushed closure frames in a
    /// single round-trip.
    fn stream_closure(
        &self,
        root: TreeHash,
        sink: &mut dyn FnMut(TreeHash, Bytes) -> Result<(), StoreError>,
    ) -> Result<usize, StoreError> {
        if let Some(bytes) = self.fetch_block(&root)? {
            sink(root, bytes)?;
            return Ok(1);
        }
        Ok(0)
    }
}

/// Configuration for [`RemoteBlockStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteBlockStoreConfig {
    /// Maximum missing hashes requested per `fetch_blocks` call (clamped to `>= 1`).
    pub max_batch_size: usize,
    /// Verify every remotely fetched block's cryptographic digest before caching or returning it.
    pub verify_on_fetch: bool,
    /// Forward `BlockStore::put` / `put_many` writes to the remote transport as well as the local
    /// cache (default `false`: local cache absorbs writes until explicitly pushed).
    pub write_through: bool,
}

impl Default for RemoteBlockStoreConfig {
    fn default() -> Self {
        Self {
            max_batch_size: DEFAULT_REMOTE_BATCH_SIZE,
            verify_on_fetch: true,
            write_through: false,
        }
    }
}

/// Snapshot telemetry for a [`RemoteBlockStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RemoteTransportStats {
    pub local_hits: u64,
    pub remote_fetches: u64,
    pub remote_batches: u64,
    pub singleflight_coalesced: u64,
    pub remote_bytes_received: u64,
    pub remote_writes: u64,
    pub streamed_blocks: u64,
    pub digest_mismatches: u64,
}

struct InflightSlot {
    state: Mutex<Option<Result<Option<Bytes>, String>>>,
    cvar: Condvar,
}

struct RemoteStatsCounters {
    local_hits: AtomicU64,
    remote_fetches: AtomicU64,
    remote_batches: AtomicU64,
    singleflight_coalesced: AtomicU64,
    remote_bytes_received: AtomicU64,
    remote_writes: AtomicU64,
    streamed_blocks: AtomicU64,
    digest_mismatches: AtomicU64,
}

impl Default for RemoteStatsCounters {
    fn default() -> Self {
        Self {
            local_hits: AtomicU64::new(0),
            remote_fetches: AtomicU64::new(0),
            remote_batches: AtomicU64::new(0),
            singleflight_coalesced: AtomicU64::new(0),
            remote_bytes_received: AtomicU64::new(0),
            remote_writes: AtomicU64::new(0),
            streamed_blocks: AtomicU64::new(0),
            digest_mismatches: AtomicU64::new(0),
        }
    }
}

/// Caching, verifying, singleflight-coalescing [`BlockStore`] and [`BlockReader`] combining a
/// local cache `C` (default [`ShardedBlockStore<MemStore>`]) with any [`RemoteBlockTransport`]
/// `T`.
pub struct RemoteBlockStore<T, C = ShardedBlockStore<MemStore>> {
    transport: T,
    local: C,
    config: RemoteBlockStoreConfig,
    inflight: Mutex<HashMap<TreeHash, Arc<InflightSlot>>>,
    stats: RemoteStatsCounters,
}

impl<T: RemoteBlockTransport> RemoteBlockStore<T, ShardedBlockStore<MemStore>> {
    /// Construct a `RemoteBlockStore` backed by a local in-memory [`ShardedBlockStore`] using
    /// [`DEFAULT_SHARD_COUNT`] (64) shards and default verification settings.
    pub fn new(transport: T) -> Self {
        Self::with_local_and_config(
            transport,
            ShardedBlockStore::in_memory(DEFAULT_SHARD_COUNT),
            RemoteBlockStoreConfig::default(),
        )
    }

    /// Construct a `RemoteBlockStore` backed by a local in-memory [`ShardedBlockStore`] with a
    /// custom shard count (`shard_count >= 1`).
    pub fn with_shards(transport: T, shard_count: usize, config: RemoteBlockStoreConfig) -> Self {
        Self::with_local_and_config(
            transport,
            ShardedBlockStore::in_memory(shard_count.max(1)),
            config,
        )
    }
}

impl<T: RemoteBlockTransport, C: BlockStore> RemoteBlockStore<T, C> {
    /// Wrap an arbitrary local cache `local` (such as [`CachedBlockStore`](crate::CachedBlockStore)
    /// or [`ShardedBlockStore`]) in front of `transport`.
    pub fn with_local_and_config(transport: T, local: C, config: RemoteBlockStoreConfig) -> Self {
        Self {
            transport,
            local,
            config: RemoteBlockStoreConfig {
                max_batch_size: config.max_batch_size.max(1),
                ..config
            },
            inflight: Mutex::new(HashMap::new()),
            stats: RemoteStatsCounters::default(),
        }
    }

    /// Borrow the underlying remote transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Borrow the local cache store.
    pub fn local_cache(&self) -> &C {
        &self.local
    }

    /// Active configuration.
    pub fn config(&self) -> RemoteBlockStoreConfig {
        self.config
    }

    /// Snapshot live telemetry counters.
    pub fn stats(&self) -> RemoteTransportStats {
        RemoteTransportStats {
            local_hits: self.stats.local_hits.load(Ordering::Relaxed),
            remote_fetches: self.stats.remote_fetches.load(Ordering::Relaxed),
            remote_batches: self.stats.remote_batches.load(Ordering::Relaxed),
            singleflight_coalesced: self.stats.singleflight_coalesced.load(Ordering::Relaxed),
            remote_bytes_received: self.stats.remote_bytes_received.load(Ordering::Relaxed),
            remote_writes: self.stats.remote_writes.load(Ordering::Relaxed),
            streamed_blocks: self.stats.streamed_blocks.load(Ordering::Relaxed),
            digest_mismatches: self.stats.digest_mismatches.load(Ordering::Relaxed),
        }
    }

    /// Stream and cache a remote closure rooted at `root`, verifying every received block's
    /// digest before populating `local`. Returns the number of newly cached blocks.
    pub fn prefetch_closure(&self, root: TreeHash) -> Result<usize, StoreError> {
        let mut cached = 0usize;
        let mut batch: Vec<(TreeHash, Bytes)> = Vec::with_capacity(self.config.max_batch_size);
        let max_batch = self.config.max_batch_size;
        self.transport.stream_closure(root, &mut |hash, bytes| {
            self.verify_fetched(hash, &bytes)?;
            self.stats
                .remote_bytes_received
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            self.stats.streamed_blocks.fetch_add(1, Ordering::Relaxed);
            batch.push((hash, bytes));
            cached += 1;
            if batch.len() >= max_batch {
                self.local.put_many(&batch)?;
                batch.clear();
            }
            Ok(())
        })?;
        if !batch.is_empty() {
            self.local.put_many(&batch)?;
        }
        Ok(cached)
    }

    /// Explicitly push a batch of blocks to the remote transport and populate the local cache.
    pub fn push_many(&self, blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
        if blocks.is_empty() {
            return Ok(());
        }
        self.transport.push_blocks(blocks)?;
        self.stats
            .remote_writes
            .fetch_add(blocks.len() as u64, Ordering::Relaxed);
        self.local.put_many(blocks)?;
        Ok(())
    }

    fn verify_fetched(&self, hash: TreeHash, bytes: &[u8]) -> Result<(), StoreError> {
        if !self.config.verify_on_fetch {
            return Ok(());
        }
        if let Err(err) = verify_block_digest(hash, bytes) {
            self.stats.digest_mismatches.fetch_add(1, Ordering::Relaxed);
            return Err(Box::new(RemoteTransportError::DigestMismatch {
                hash,
                reason: err.to_string(),
            }));
        }
        Ok(())
    }

    fn fetch_single_coalesced(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        // Fast path: check local cache first.
        if let Some(hit) = self.local.get(hash)? {
            self.stats.local_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(hit));
        }

        // Singleflight registration under inflight table lock.
        let (slot, is_leader) = {
            let mut table = self
                .inflight
                .lock()
                .map_err(|_| RemoteTransportError::Poisoned)?;
            // Re-check local cache under lock in case a leader just completed.
            if let Some(hit) = self.local.get(hash)? {
                self.stats.local_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Some(hit));
            }
            if let Some(existing) = table.get(hash) {
                self.stats
                    .singleflight_coalesced
                    .fetch_add(1, Ordering::Relaxed);
                (Arc::clone(existing), false)
            } else {
                let fresh = Arc::new(InflightSlot {
                    state: Mutex::new(None),
                    cvar: Condvar::new(),
                });
                table.insert(*hash, Arc::clone(&fresh));
                (fresh, true)
            }
        };

        if !is_leader {
            let mut guard = slot
                .state
                .lock()
                .map_err(|_| RemoteTransportError::Poisoned)?;
            while guard.is_none() {
                guard = slot
                    .cvar
                    .wait(guard)
                    .map_err(|_| RemoteTransportError::Poisoned)?;
            }
            return match guard.as_ref().expect("slot resolved") {
                Ok(opt) => Ok(opt.clone()),
                Err(msg) => Err(Box::new(RemoteTransportError::MalformedResponse(
                    msg.clone(),
                ))),
            };
        }

        // Leader executes remote fetch outside inflight lock and always broadcasts result.
        let result = (|| -> Result<Option<Bytes>, StoreError> {
            self.stats.remote_fetches.fetch_add(1, Ordering::Relaxed);
            let fetched = self.transport.fetch_block(hash)?;
            if let Some(ref bytes) = fetched {
                self.verify_fetched(*hash, bytes)?;
                self.stats
                    .remote_bytes_received
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                self.local.put(*hash, bytes.clone())?;
            }
            Ok(fetched)
        })();

        // Publish result to waiters and remove inflight slot.
        {
            let mut table = self
                .inflight
                .lock()
                .map_err(|_| RemoteTransportError::Poisoned)?;
            table.remove(hash);
            let mut state = slot
                .state
                .lock()
                .map_err(|_| RemoteTransportError::Poisoned)?;
            *state = Some(match &result {
                Ok(v) => Ok(v.clone()),
                Err(e) => Err(e.to_string()),
            });
            slot.cvar.notify_all();
        }

        result
    }
}

impl<T: RemoteBlockTransport, C: BlockStore> BlockStore for RemoteBlockStore<T, C> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        self.fetch_single_coalesced(hash)
    }

    fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
        if self.config.write_through {
            self.transport.push_blocks(&[(hash, bytes.clone())])?;
            self.stats.remote_writes.fetch_add(1, Ordering::Relaxed);
        }
        self.local.put(hash, bytes)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if self.local.contains(hash)? {
            return Ok(true);
        }
        Ok(self.fetch_single_coalesced(hash)?.is_some())
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let mut results = self.local.get_many(hashes)?;
        let mut unique_misses: Vec<TreeHash> = Vec::new();
        let mut seen = HashSet::new();
        for (h, slot) in hashes.iter().zip(results.iter()) {
            if slot.is_some() {
                self.stats.local_hits.fetch_add(1, Ordering::Relaxed);
            } else if seen.insert(*h) {
                unique_misses.push(*h);
            }
        }
        if unique_misses.is_empty() {
            return Ok(results);
        }

        let mut fetched_map: HashMap<TreeHash, Bytes> = HashMap::with_capacity(unique_misses.len());
        for chunk in unique_misses.chunks(self.config.max_batch_size) {
            self.stats.remote_batches.fetch_add(1, Ordering::Relaxed);
            self.stats
                .remote_fetches
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            let batch_res = self.transport.fetch_blocks(chunk)?;
            if batch_res.len() != chunk.len() {
                return Err(Box::new(RemoteTransportError::MalformedResponse(format!(
                    "batch fetch returned {} items for {} requested hashes",
                    batch_res.len(),
                    chunk.len()
                ))));
            }
            let mut to_cache: Vec<(TreeHash, Bytes)> = Vec::with_capacity(chunk.len());
            for (&h, maybe_bytes) in chunk.iter().zip(batch_res) {
                if let Some(bytes) = maybe_bytes {
                    self.verify_fetched(h, &bytes)?;
                    self.stats
                        .remote_bytes_received
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    to_cache.push((h, bytes.clone()));
                    fetched_map.insert(h, bytes);
                }
            }
            if !to_cache.is_empty() {
                self.local.put_many(&to_cache)?;
            }
        }

        for (h, slot) in hashes.iter().zip(results.iter_mut()) {
            if slot.is_none()
                && let Some(bytes) = fetched_map.get(h)
            {
                *slot = Some(bytes.clone());
            }
        }
        Ok(results)
    }

    fn put_many(&self, blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
        if self.config.write_through && !blocks.is_empty() {
            self.transport.push_blocks(blocks)?;
            self.stats
                .remote_writes
                .fetch_add(blocks.len() as u64, Ordering::Relaxed);
        }
        self.local.put_many(blocks)
    }
}

impl<T: RemoteBlockTransport, C: BlockStore + Send + Sync> BlockReader for RemoteBlockStore<T, C> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        BlockStore::get(self, hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        BlockStore::contains(self, hash)
    }
}

// ---------------------------------------------------------------------------
// Binary Wire Framing Helpers for Batched & Streaming CAS Endpoints
// ---------------------------------------------------------------------------

/// Format a [`TreeHash`] as its URL path segments `(alg_u8, lower_hex_64)`.
pub fn format_hash_path(hash: &TreeHash) -> (u8, String) {
    let mut hex = String::with_capacity(64);
    for &b in hash.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    (hash.algorithm_id().as_u8(), hex)
}

/// Encode a `POST /blocks/batch` request body: sequence of 33-byte `(alg_id || digest[32])` keys.
pub fn encode_batch_request(hashes: &[TreeHash]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hashes.len() * 33);
    for h in hashes {
        out.push(h.algorithm_id().as_u8());
        out.extend_from_slice(h.as_bytes());
    }
    out
}

/// Decode a `POST /blocks/batch` request body back into [`TreeHash`] keys.
pub fn decode_batch_request(bytes: &[u8]) -> Result<Vec<TreeHash>, RemoteTransportError> {
    if !bytes.len().is_multiple_of(33) {
        return Err(RemoteTransportError::MalformedResponse(format!(
            "batch request length {} is not a multiple of 33",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(bytes.len() / 33);
    let (chunks, _) = bytes.as_chunks::<33>();
    for chunk in chunks {
        let alg = AlgorithmId::from_u8(chunk[0]).map_err(|_| {
            RemoteTransportError::MalformedResponse(format!(
                "invalid algorithm id {} in batch request",
                chunk[0]
            ))
        })?;
        let digest: [u8; 32] = chunk[1..33].try_into().unwrap();
        out.push(TreeHash::with_algorithm_id(alg, digest));
    }
    Ok(out)
}

/// Encode a `POST /blocks/batch` response body (`[present: u8, if 1: u32_le len, bytes[len]]*`).
pub fn encode_batch_response(blocks: &[Option<Bytes>]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in blocks {
        match item {
            None => out.push(0),
            Some(b) => {
                out.push(1);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
        }
    }
    out
}

/// Decode a `POST /blocks/batch` response body into `expected_count` optional blocks.
pub fn decode_batch_response(
    mut bytes: &[u8],
    expected_count: usize,
) -> Result<Vec<Option<Bytes>>, RemoteTransportError> {
    let mut out = Vec::with_capacity(expected_count);
    for _ in 0..expected_count {
        let (&present, rest) = bytes.split_first().ok_or_else(|| {
            RemoteTransportError::MalformedResponse("truncated batch response".into())
        })?;
        bytes = rest;
        match present {
            0 => out.push(None),
            1 => {
                if bytes.len() < 4 {
                    return Err(RemoteTransportError::MalformedResponse(
                        "truncated block length in batch response".into(),
                    ));
                }
                let len = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
                bytes = &bytes[4..];
                if bytes.len() < len {
                    return Err(RemoteTransportError::MalformedResponse(
                        "truncated block payload in batch response".into(),
                    ));
                }
                let (payload, tail) = bytes.split_at(len);
                bytes = tail;
                out.push(Some(Bytes::copy_from_slice(payload)));
            }
            other => {
                return Err(RemoteTransportError::MalformedResponse(format!(
                    "invalid presence tag {other} in batch response"
                )));
            }
        }
    }
    if !bytes.is_empty() {
        return Err(RemoteTransportError::MalformedResponse(
            "trailing bytes in batch response".into(),
        ));
    }
    Ok(out)
}

/// Encode a single streaming closure frame (`alg_id: u8 || digest[32] || len: u32_le || payload`).
pub fn encode_closure_frame(hash: &TreeHash, payload: &[u8], out: &mut Vec<u8>) {
    out.push(hash.algorithm_id().as_u8());
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
}

/// Stream-decode closure frames from any `Read` source directly into `sink`.
pub fn decode_closure_stream(
    mut reader: impl Read,
    sink: &mut dyn FnMut(TreeHash, Bytes) -> Result<(), StoreError>,
) -> Result<usize, StoreError> {
    let mut count = 0usize;
    let mut header = [0u8; 37];
    loop {
        let mut read_so_far = 0usize;
        while read_so_far < header.len() {
            let n = reader
                .read(&mut header[read_so_far..])
                .map_err(RemoteTransportError::Io)?;
            if n == 0 {
                if read_so_far == 0 {
                    return Ok(count);
                }
                return Err(Box::new(RemoteTransportError::MalformedResponse(
                    "truncated closure frame header".into(),
                )));
            }
            read_so_far += n;
        }
        let alg = AlgorithmId::from_u8(header[0]).map_err(|_| {
            RemoteTransportError::MalformedResponse(format!(
                "invalid algorithm id {} in closure frame",
                header[0]
            ))
        })?;
        let digest: [u8; 32] = header[1..33].try_into().unwrap();
        let len = u32::from_le_bytes(header[33..37].try_into().unwrap()) as usize;
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(RemoteTransportError::Io)?;
        sink(TreeHash::with_algorithm_id(alg, digest), Bytes::from(buf))?;
        count += 1;
    }
}

// ---------------------------------------------------------------------------
// Zero-Dependency HTTP/1.1 CAS Transport (`HttpCasTransport`)
// ---------------------------------------------------------------------------

/// Configuration for [`HttpCasTransport`].
#[derive(Clone, Debug)]
pub struct HttpCasConfig {
    /// Base HTTP URL, e.g. `"http://127.0.0.1:8080/v1"`.
    pub base_url: String,
    /// Optional socket read/write timeout (default: 15s).
    pub timeout: Option<Duration>,
    /// Additional HTTP request headers (for example `("Authorization", "Bearer ...")`).
    pub headers: Vec<(String, String)>,
}

impl HttpCasConfig {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            timeout: Some(Duration::from_secs(15)),
            headers: Vec::new(),
        }
    }

    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// Zero-dependency HTTP/1.1 content-addressed [`RemoteBlockTransport`] speaking:
///
/// - `GET  {prefix}/blocks/{alg}/{hex}` -> raw block bytes (`404` -> `None`)
/// - `PUT  {prefix}/blocks/{alg}/{hex}` -> store raw block bytes
/// - `POST {prefix}/blocks/batch` -> binary batch multi-get ([`encode_batch_request`] /
///   [`decode_batch_response`])
/// - `GET  {prefix}/closures/{alg}/{hex}` -> streaming closure frames ([`decode_closure_stream`])
///
/// Supports both `Content-Length` and `Transfer-Encoding: chunked` HTTP/1.1 responses.
#[derive(Clone, Debug)]
pub struct HttpCasTransport {
    host: String,
    port: u16,
    prefix: String,
    timeout: Option<Duration>,
    headers: Vec<(String, String)>,
}

impl HttpCasTransport {
    /// Parse `base_url` (e.g. `"http://127.0.0.1:8080/v1"`) and construct an `HttpCasTransport`.
    pub fn new(base_url: impl Into<String>) -> Result<Self, RemoteTransportError> {
        Self::from_config(HttpCasConfig::new(base_url))
    }

    /// Construct an `HttpCasTransport` from explicit [`HttpCasConfig`].
    pub fn from_config(config: HttpCasConfig) -> Result<Self, RemoteTransportError> {
        let rest = config.base_url.strip_prefix("http://").ok_or_else(|| {
            RemoteTransportError::InvalidEndpoint {
                url: config.base_url.clone(),
                reason: "expected `http://` scheme (use a TLS-terminating proxy or custom RemoteBlockTransport for HTTPS)",
            }
        })?;
        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(RemoteTransportError::InvalidEndpoint {
                url: config.base_url,
                reason: "missing host",
            });
        }
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            let parsed = p
                .parse::<u16>()
                .map_err(|_| RemoteTransportError::InvalidEndpoint {
                    url: config.base_url.clone(),
                    reason: "invalid port",
                })?;
            (h.to_owned(), parsed)
        } else {
            (authority.to_owned(), 80)
        };
        let prefix = path_part.trim_end_matches('/').to_owned();
        Ok(Self {
            host,
            port,
            prefix,
            timeout: config.timeout,
            headers: config.headers,
        })
    }

    fn connect(&self) -> Result<TcpStream, RemoteTransportError> {
        let stream = TcpStream::connect((self.host.as_str(), self.port))?;
        stream.set_read_timeout(self.timeout)?;
        stream.set_write_timeout(self.timeout)?;
        Ok(stream)
    }

    fn send_request(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, HttpBodyReader), RemoteTransportError> {
        let mut stream = self.connect()?;
        let mut req = Vec::with_capacity(256 + body.len());
        let host_header = if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        write!(
            &mut req,
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
        )?;
        for (k, v) in &self.headers {
            write!(&mut req, "{k}: {v}\r\n")?;
        }
        if !body.is_empty() || method == "POST" || method == "PUT" {
            write!(
                &mut req,
                "Content-Type: application/octet-stream\r\nContent-Length: {}\r\n",
                body.len()
            )?;
        }
        req.extend_from_slice(b"\r\n");
        req.extend_from_slice(body);
        stream.write_all(&req)?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line)?;
        let mut parts = status_line.split_whitespace();
        let _http_ver = parts.next().ok_or_else(|| {
            RemoteTransportError::MalformedResponse("empty HTTP status line".into())
        })?;
        let status: u16 = parts
            .next()
            .ok_or_else(|| {
                RemoteTransportError::MalformedResponse("missing HTTP status code".into())
            })?
            .parse()
            .map_err(|_| {
                RemoteTransportError::MalformedResponse(format!(
                    "invalid HTTP status line `{}`",
                    status_line.trim()
                ))
            })?;

        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((name, val)) = line.split_once(':') {
                let lower = name.trim().to_ascii_lowercase();
                let val_trim = val.trim();
                if lower == "content-length" {
                    content_length = Some(val_trim.parse::<usize>().map_err(|_| {
                        RemoteTransportError::MalformedResponse(format!(
                            "invalid Content-Length `{val_trim}`"
                        ))
                    })?);
                } else if lower == "transfer-encoding"
                    && val_trim.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }

        let body_reader = if chunked {
            HttpBodyReader::Chunked(ChunkedReader::new(reader))
        } else if let Some(len) = content_length {
            HttpBodyReader::Fixed {
                reader,
                remaining: len,
            }
        } else {
            HttpBodyReader::UntilEof(reader)
        };
        Ok((status, body_reader))
    }
}

enum HttpBodyReader {
    Fixed {
        reader: BufReader<TcpStream>,
        remaining: usize,
    },
    Chunked(ChunkedReader<BufReader<TcpStream>>),
    UntilEof(BufReader<TcpStream>),
}

impl Read for HttpBodyReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Fixed { reader, remaining } => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let max = buf.len().min(*remaining);
                let n = reader.read(&mut buf[..max])?;
                *remaining -= n;
                Ok(n)
            }
            Self::Chunked(c) => c.read(buf),
            Self::UntilEof(r) => r.read(buf),
        }
    }
}

struct ChunkedReader<R> {
    reader: R,
    chunk_remaining: usize,
    done: bool,
}

impl<R: BufRead> ChunkedReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            chunk_remaining: 0,
            done: false,
        }
    }

    fn read_next_chunk_size(&mut self) -> std::io::Result<usize> {
        let mut line = String::new();
        let n = self.reader.read_line(&mut line)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading chunk size",
            ));
        }
        let hex = line.split(';').next().unwrap_or("").trim();
        usize::from_str_radix(hex, 16).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid chunk size `{hex}`"),
            )
        })
    }

    fn consume_crlf(&mut self) -> std::io::Result<()> {
        let mut crlf = [0u8; 2];
        self.reader.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        Ok(())
    }
}

impl<R: BufRead> Read for ChunkedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.chunk_remaining == 0 {
            let next = self.read_next_chunk_size()?;
            if next == 0 {
                // Consume trailing empty line after 0-length terminator chunk.
                let mut trailer = String::new();
                let _ = self.reader.read_line(&mut trailer)?;
                self.done = true;
                return Ok(0);
            }
            self.chunk_remaining = next;
        }
        let to_read = buf.len().min(self.chunk_remaining);
        let n = self.reader.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF inside chunk payload",
            ));
        }
        self.chunk_remaining -= n;
        if self.chunk_remaining == 0 {
            self.consume_crlf()?;
        }
        Ok(n)
    }
}

impl RemoteBlockTransport for HttpCasTransport {
    fn fetch_block(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        let (alg, hex) = format_hash_path(hash);
        let path = format!("{}/blocks/{alg}/{hex}", self.prefix);
        let (status, mut body) = self.send_request("GET", &path, &[])?;
        match status {
            200 => {
                let mut buf = Vec::new();
                body.read_to_end(&mut buf)
                    .map_err(RemoteTransportError::Io)?;
                Ok(Some(Bytes::from(buf)))
            }
            404 => Ok(None),
            other => Err(Box::new(RemoteTransportError::HttpStatus {
                status: other,
                detail: format!("GET {path}"),
            })),
        }
    }

    fn fetch_blocks(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let req_body = encode_batch_request(hashes);
        let path = format!("{}/blocks/batch", self.prefix);
        let (status, mut body) = self.send_request("POST", &path, &req_body)?;
        if status != 200 {
            return Err(Box::new(RemoteTransportError::HttpStatus {
                status,
                detail: format!("POST {path}"),
            }));
        }
        let mut raw = Vec::new();
        body.read_to_end(&mut raw)
            .map_err(RemoteTransportError::Io)?;
        Ok(decode_batch_response(&raw, hashes.len())?)
    }

    fn push_blocks(&self, blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
        for (hash, bytes) in blocks {
            let (alg, hex) = format_hash_path(hash);
            let path = format!("{}/blocks/{alg}/{hex}", self.prefix);
            let (status, _body) = self.send_request("PUT", &path, bytes)?;
            if !(200..300).contains(&status) {
                return Err(Box::new(RemoteTransportError::HttpStatus {
                    status,
                    detail: format!("PUT {path}"),
                }));
            }
        }
        Ok(())
    }

    fn stream_closure(
        &self,
        root: TreeHash,
        sink: &mut dyn FnMut(TreeHash, Bytes) -> Result<(), StoreError>,
    ) -> Result<usize, StoreError> {
        let (alg, hex) = format_hash_path(&root);
        let path = format!("{}/closures/{alg}/{hex}", self.prefix);
        let (status, body) = self.send_request("GET", &path, &[])?;
        match status {
            200 => decode_closure_stream(body, sink),
            404 => Ok(0),
            other => Err(Box::new(RemoteTransportError::HttpStatus {
                status: other,
                detail: format!("GET {path}"),
            })),
        }
    }
}
