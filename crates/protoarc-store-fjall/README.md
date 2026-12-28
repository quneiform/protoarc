# protoarc-store-fjall

Pure-safe (`#![forbid(unsafe_code)]`) pure-Rust LSM-tree `StorageProvider` for ProtoArc backed by fjall.

## Capabilities

- Implements `StorageProvider`, `SnapshotView`, `WriteTransaction`, `BlockReader`, `BlockWriter`, and `BulkIngestWriter` (`begin_bulk_ingest`) with MVCC snapshots, zero-copy `bytes::Bytes` reads via `Bytes::from_owner` over `fjall::UserValue`, LZ4 compression, and background compaction.
- Native `OrderedReader` and `OrderedWriter` keyspaces matching canonical `OrderedProtoMap` (PA3B) roots, updated atomically via 0.9.2 cold-spine `OrderedDelta::commit_cold_into_tx` / `ColdOrderedPatch` and `OrderedIndexCatalog`.
- Supports `SyncMode::Buffered` and `SyncMode::Synced` (`PersistMode::SyncAll`), `PublishedManifest` durable holds, and closed-index `reclaim_unreachable`.

See the [ProtoArc 0.5 Developer Guide](../../docs/protoarc-05-guide.md) and [examples/padb](../../examples/padb/README.md) for provider selection, ordered-index acceleration, and conformance testing.
