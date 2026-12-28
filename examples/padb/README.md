# PaDB — Hard Disclosure-Plane Locality and Soft 2D Morton Locality

PaDB is a runnable, Spanner-inspired example database built directly on ProtoArc 0.9.2. It combines two complementary locality models inside a single transactional API:

- **Hard locality over disclosure planes (mandatory, fail-closed).** Field ownership comes directly from `protoarc.sieve` options in [padb_geo_ledger.proto](proto/padb_geo_ledger.proto), extracted into three planes: public, eu_residency, and domain-encrypted enclave_notes. Each hard domain owns disjoint physical storage providers, replica zones, deduplication scopes, and erasure boundaries. The enclave_notes domain AEAD-seals and index-blinds every entity and index block through `EncryptedBlockStore`, authenticates the caller's `ClassEpochKey` on every read, and isolates its `OrderedBucketCache` per snapshot. Cross-domain boundaries requiring epoch salting anchor epoch-salted `SaltedRecordTree` commitments instead of plaintext, mixed-plane inline blocks are refused fail-closed, `verify_split_closures` audits persisted `PA3B`/`PA3M`/`PA3C` closures through `protoarc::verify_closure`, and shredding one domain leaves proofs in other domains intact.
- **Soft locality over 2D Morton Z-order maps (advisory, performance-oriented).** Within each hard domain, records are keyed by 2D Morton Z-order coordinates (`OrderedKey::from_morton_with_tie`) inside dynamically split and merged ordered Patricia tablets. Each split maintains its ordered indexes strictly through `OrderedIndexCatalog::plan_delta_with_leaf_children`, pre-encoded `ColdOrderedPatch` replication, and `ColdOrderedView::with_cache` (`OrderedBucketCache`) — never keeping a full hot `OrderedProtoMap` in RAM — while locality hints route spatially nearby records onto matching 4x4 spatial tile shard buckets, localized 2D bounding-box queries touch only overlapping splits and soft shards, and bounded-stale snapshots serve from same-zone followers with zero leader RPCs.
- **Zero global roots on the write path, optional verifiable roots on read.** Single-split writes take a one-round fast path with no 2PC and no global root computation, while multi-split and cross-plane writes run 2PC with TrueTime commit-wait and crash-safe `delivery_roots` holds. Read snapshots lazily mint Entity, Split, Domain, or Global roots. Domain roots use ProtoArc's core `fold_cold_roots` across dynamic splits — reading only the split root blocks without scanning rows — to produce a canonical root bit-for-bit identical to an unsplit map across SHA-256, BLAKE3, and Keccak-256 (including dynamically demanded algorithms via `register_index_demand`), with offline verification of 2D Morton box proofs, range proofs, and proof envelopes via protoarc-rule.

See [SPEC.md](SPEC.md) for the broader distributed architecture and proposed ProtoArc 1.0 core hooks.

## Run and Test

```bash
# End-to-end demo (3 hard planes, 256 2D Morton records, 4 dynamic splits,
# bounded-stale follower box query, split-invariant MortonBoxProof, dynamic
# Keccak-256 FunctorDemand, fail-closed verify_closure audit, and crypto-shredding)
cargo run -p protoarc-padb-example --example geo_ledger_demo

# Acceptance suites: hard locality (H1-H5), soft 2D Morton locality (S1-S4),
# and 2PC / crash-GC / dynamic split-merge invariance / offline proofs
cargo test -p protoarc-padb-example

# Release benchmark: 0.9.2 cold-spine vs 0.9.1 hot ordered commits, FunctorDemand skips,
# Redb/SQLite/Fjall native acceleration, PaDB vs bare BTreeMap & SQLite WAL, and 8-split folding
cargo run --release -p protoarc-padb-example --example padb_bench
```
