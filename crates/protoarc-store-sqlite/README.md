# protoarc-store-sqlite

Pure-safe (`#![forbid(unsafe_code)]`) single-file WAL B-tree `StorageProvider` for ProtoArc backed by bundled SQLite (rusqlite).

## Capabilities

- Implements `StorageProvider`, `SnapshotView`, `WriteTransaction`, `BlockReader`, `BlockWriter`, and `BulkIngestWriter` (`begin_bulk_ingest`) over WAL-mode SQLite (`synchronous = FULL`, `fullfsync = ON`) with MVCC read snapshots.
- Native `OrderedReader` and `OrderedWriter` tables matching canonical `OrderedProtoMap` (PA3B) roots, updated atomically via 0.9.2 cold-spine `OrderedDelta::commit_cold_into_tx` / `ColdOrderedPatch` and `OrderedIndexCatalog`.
- Supports buffered group commits (`SyncMode::Buffered`) and synced commits (`SyncMode::Synced`), `PublishedManifest` durable holds, and closed-index `reclaim_unreachable`.

See the [ProtoArc 0.5 Developer Guide](../../docs/protoarc-05-guide.md) and [examples/padb](../../examples/padb/README.md) for provider selection, ordered-index acceleration, and conformance testing.
