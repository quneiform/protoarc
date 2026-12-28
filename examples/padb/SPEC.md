# PaDB Specification

> **Status: Design specification and runnable ProtoArc 0.9.2 reference implementation.** A working in-process reference implementation (protoarc-padb-example) exercising hard disclosure-plane locality, soft 2D Morton Z-order splits and shard affinity, cold-spine `OrderedIndexCatalog` + `ColdOrderedPatch` + `OrderedBucketCache` indexing, TrueTime commit-wait, 2PC `delivery_roots` crash-GC holds, dynamic split/merge root invariance, fail-closed `verify_closure` audits, and offline 2D Morton box and proof-envelope verification lives alongside this document (see [README.md](README.md)). Section 8 tracks the ProtoArc 0.9.2 primitives already shipped versus the four additive core hooks proposed for ProtoArc 1.0.

PaDB (`examples/padb/`) is a Spanner-inspired distributed database design built directly on ProtoArc. It demonstrates how ProtoArc's structural-sharing, content-addressed, and selective-disclosure primitives compose into a horizontally sharded transactional database that:

- Enforces both hard locality (mandatory, fail-closed isolation for disclosure planes, data residency, and enclaves) and soft locality (advisory key-range clustering, parent-child interleaving, and local follower reads).
- Never requires a global root hash on the write path, yet permits arbitrarily many verifiable roots — per entity, per split, per disclosure plane, per key range, or globally — over any consistent snapshot timestamp.
- Preserves essentially the same ProtoArc developer API (`ProtoTree`, `RootedTree`, `ProvableTree`, `SnapshotView`, `WriteTransaction`, `OrderedReader`, `OrderedWriter`, `WatchSet`, `FieldDiff`, and `ProofEnvelope`).

This document defines the architecture, invariants, API surface, verification suite, and minimal ProtoArc core trait extensions motivated by PaDB.

---

## 1. Goals and Non-Goals

### Goals

- **Horizontal write scaling without global root bottlenecks.** Single-split writes commit in one consensus round; multi-split transactions use two-phase commit across only the participating splits. Computing a global tree hash is strictly optional and off the write path.
- **Hard locality as a fail-closed contract.** Disclosure planes (for example EU residency, HIPAA clinical notes, or tenant vaults) map to disjoint physical placement domains with independent storage providers, encryption keys, deduplication scopes, and erasure boundaries.
- **Soft locality as a first-class performance property.** Within each hard domain, keys are range-partitioned into radix-aligned splits with parent-child interleaving and slab/shard locality hints so entity-local queries and range scans touch one split and adjacent memory pages.
- **Split-invariant canonical roots.** Folding split roots within a domain yields the exact same canonical `OrderedProtoMap` SHA-256 or BLAKE3 tree hash as an unsplit single-node tree, unchanged across tablet splits and merges, and verifiable by protoarc-rule and protoarc-wasm with zero wire-format changes.
- **Plausible, runnable systems engineering.** Every invariant in this spec is exercised by deterministic multi-replica tests with real ProtoArc storage providers, simulated clock uncertainty, leader failover, crash recovery, and storage-counter assertions.

### Explicit Non-Goals

- **No SQL planner or query optimizer.** PaDB exposes ProtoArc's typed field-path, ordered-key, derived-index, and watch APIs rather than a SQL front end.
- **No production GPS or atomic-clock daemon.** PaDB defines a pluggable `Clock` trait returning TrueTime-style uncertainty intervals `[earliest, latest]` and ships a deterministic simulator with configurable skew epsilon to exercise real commit-wait and safe-time reads.
- **No bespoke wire-level Raft RPC stack in the example crate.** Consensus is abstracted behind a `ConsensusGroup` trait with an in-process replicated quorum simulator supporting message drop, reordering, partitions, leader election, and durable per-replica storage providers. Real network transports (gRPC or HTTP) plug into the same seam.

---

## 2. Architecture Overview

PaDB separates the cluster into a lightweight placement catalog and independent replicated split groups partitioned first by hard placement domain and second by ordered key prefix:

```text
                         +----------------------------------+
                         |        Application Client        |
                         |  PaDbSnapshot  /  PaDbWriteTx    |
                         |  ProtoTree  /  OrderedReader     |
                         +----------------+-----------------+
                                          |
                   +----------------------+----------------------+
                   |                                             |
                   v                                             v
     +---------------------------+                 +---------------------------+
     |    Placement Catalog      |                 |    Async Root Rollers     |
     | (Domain, Prefix) -> Split |                 | (optional epoch Cuts for  |
     |  Replica set + hard rules |                 |  tenant / plane / global) |
     +-------------+-------------+                 +-------------+-------------+
                   |                                             |
     ==============|===== HARD LOCALITY BOUNDARY ================|==============
                   |                                             |
     +-------------v-----------------+             +-------------v-----------------+
     |  Hard Domain: global_public   |             |  Hard Domain: eu_residency    |
     |  Replicas: global pool        |             |  Replicas: eu-central only    |
     |  Store: ProtectedSlab / Fjall |             |  Store:ProtectedSlab / EU     |
     |                               |             |                               |
     |  +-------------------------+  |             |  +-------------------------+  |
     |  | Split [00..7f) (Raft)   |  |             |  | Split [00..ff) (Raft)   |  |
     |  |  - OrderedProtoMap root |  |             |  |  - OrderedProtoMap root |  |
     |  |  - PAM1 split cuts      |  |             |  |  - PAM1 split cuts      |  |
     |  |  - Soft LocalityHint    |  |             |  |  - Soft LocalityHint    |  |
     |  +-------------------------+  |             |  +-------------------------+  |
     |  +-------------------------+  |             |                               |
     |  | Split [80..ff) (Raft)   |  |             +-------------------------------+
     |  +-------------------------+  |
     +-------------------------------+
                                                   +-------------------------------+
                                                   |  Hard Domain: enclave_notes   |
                                                   |  Replicas: isolated vault pool|
                                                   |  Store: EncryptedBlockStore   |
                                                   |  Key: ClassEpochKey (blinded) |
                                                   +-------------------------------+
```

Key structural consequences of this layout:

1. **A split is the atomic unit of consensus, placement, storage, and garbage collection.** Every split owns a contiguous key range inside exactly one hard placement domain and persists its blocks and versioned cut manifests in a standard ProtoArc `StorageProvider` on each replica.
2. **Hard domains never share physical storage or replica pools.** Routing enters a domain before resolving a key split, so cross-domain data leakage is prevented structurally rather than by ad-hoc filtering at read time.
3. **Global state is a view, not a bottleneck.** There is no global write lock and no synchronous global Merkle root. Consistent reads across splits coordinate through timestamps; verifiable roots across splits fold lazily from 32-byte split manifests.

---

## 3. Hard Locality vs. Soft Locality

ProtoArc needs two distinct locality primitives because security/compliance boundaries and performance clustering have opposite failure semantics:

| Dimension | Hard locality (placement domain) | Soft locality (clustering hint) |
|---|---|---|
| Contract | Mandatory, fail-closed | Advisory, best-effort |
| Typical use | Disclosure planes, GDPR/HIPAA residency, tenant vaults, isolated encrypted domains | Range scans, interleaved child rows, page-cache warmth, follower reads |
| Missing or mismatched target | Refused with `PaDbError::HardLocalityViolation` | Falls back gracefully to any replica or slab in the same hard domain |
| Content-addressed dedup | Strictly isolated per domain | Shared freely across hints within the same domain |
| Garbage collection and erasure | Independent per domain; supports domain-level crypto-shredding | Shared reclamation pass inside the split's storage provider |
| Cross-boundary reference | Explicit cold `DomainRef` (or salted commitment) with capability check | Direct child reference or inline bytes inside the same block |

### Hard Locality Invariants (H1–H5)

- **H1 — Single-domain splits.** Every split belongs to exactly one `PlacementDomain`. No split, replica set, WAL, slab file, or `PublishedManifest` table may hold blocks from two distinct hard domains.
- **H2 — Fail-closed placement and routing.** Every read, write, and replication message carries its target `PlacementDomain`. If a replica, storage provider, or caller lacks authority or physical residency for that domain, the operation fails closed and performs zero reads or writes against unauthorized stores.
- **H3 — Domain-isolated deduplication and retention.** Content-addressed deduplication, `BlockWriter::try_retain`, `SharedBlockPool`, and `StorageProvider::reclaim_unreachable` are scoped by `PlacementDomain`. Identical byte sequences stored in two distinct domains produce independent physical blocks (and blinded storage keys where encrypted) so neither domain depends on the other's storage lifetime and neither leaks content confirmation to the other.
- **H4 — No mixed-plane inline blocks.** No serialized `PA3M`, `PA3B`, `PA3C`, or `PA3L` block may contain inline plaintext bytes belonging to two different hard domains. When a logical Protobuf message spans multiple hard domains via `protoarc.sieve` annotations, dehydration decomposes it at every domain boundary:
  - A parent block in domain A may point to a child subtree in domain B only via a `DomainRef` cold stub (carrying domain ID and child tree hash), never by inlining domain B's fields.
  - When domain B marks a path with `require_epoch_salt = true` (protecting low-entropy fields such as booleans, dates, or national IDs from offline dictionary probing by readers who can see domain A's parent block), the cross-domain boundary carries an epoch-salted commitment (`PHS3` / `ClassEpochKey` derived salt) rather than a raw unsalted digest.
  - If a schema attempts to place an inline scalar or byte field from domain B directly inside a domain A message without a valid boundary representation, dehydration refuses the write fail-closed.
- **H5 — Independent crypto-shredding and erasure.** Destroying a domain's `ClassEpochKey` (or dropping its domain splits) renders all blocks in that domain unreadable or physically removed without scanning, mutating, or invalidating proofs over any other hard domain.

### Soft Locality Invariants (S1–S4)

- **S1 — Ordered radix splits.** Within a hard domain, keys are encoded with `OrderedKey` and partitioned along byte-prefix boundaries into contiguous splits so range scans, prefix scans, and adjacent inserts touch the minimum number of splits.
- **S2 — Parent-child interleaving.** Child tables declared as interleaved under a parent table encode their keys as `(table_group_id, parent_pk, child_tag, child_pk)`. Because the parent and its children share a prefix, entity-local joins and sub-collections land in the same split and maintain contiguous disk order.
- **S3 — Intra-split slab and shard affinity.** Every block written to a split's `StorageProvider` carries a `LocalityHint` populated from `(namespace_id = table_id, depth = trie_depth, key_prefix = first 8 key bytes)`. A locality-aware `ShardedBlockStore` or `MmapProtectedSlab` router clusters blocks sharing a key prefix into the same shard and page-cache region.
- **S4 — Bounded-stale follower reads.** A snapshot opened at `t_read <= now - max_staleness` routes to the closest replica (by configured locality distance) within the target hard domain whose safe time already covers `t_read`, serving reads with zero leader round-trips.

---

## 4. Data Model, Schema, and Interleaving

PaDB schemas are standard Protocol Buffers (edition 2023) annotated with `protoarc.sieve` use-class options.

### Shipped Reference Schema: Multi-Plane Geo-Temporal Ledger

The runnable crate compiles [proto/padb_geo_ledger.proto](proto/padb_geo_ledger.proto) via protoarc-codegen and extracts its `UseClassSieve` directly from the embedded `FileDescriptorSet`:

- `padb.geo.v1.GeoRecord` stores public spatial fields (`tenant_id`, `record_id`, `coord_x`, `coord_y`, `cohort_flags`, `category`) in the `public` domain, `ResidentIdentity eu_identity` in `eu_residency` (`require_epoch_salt: true`), and `EnclaveNotes enclave_notes` in `enclave_notes` (`require_epoch_salt: true`, AEAD-sealed and index-blinded via `EncryptedBlockStore`).
- Every row key is a canonical 24-byte 2D Morton Z-order key (`OrderedKey::from_morton_with_tie([coord_x, coord_y], record_id)`), giving 2D spatial clustering across 16-way nibble-radix `PA3B` tablets and 4x4 spatial tile soft-locality shard buckets (`LocalityHint::key_prefix`).

### Illustrative Parent-Child Interleaving Pattern (Multi-Table Extension)

For workloads with hierarchical child tables (such as a multi-region clinical ledger), the same key-prefix model extends directly to parent-child interleaving:

```protobuf
edition = "2023";

package padb.clinical.v1;

import "protoarc/path.proto";
import "padb/schema.proto";

message PatientRecord {
  option (padb.table) = {
    table_id: 1
    primary_key: ["tenant_id", "patient_id"]
    default_domain: "global_public"
  };

  uint64 tenant_id = 1 [(protoarc.sieve) = { use_classes: ["global_public"] }];
  uint64 patient_id = 2 [(protoarc.sieve) = { use_classes: ["global_public"] }];
  uint32 cohort_flags = 3 [(protoarc.sieve) = { use_classes: ["global_public"] }];

  // Hard locality: EU residency domain, epoch-salted cross-domain boundary.
  PatientIdentity eu_identity = 4 [
    (protoarc.sieve) = {
      use_classes: ["eu_residency"]
      require_epoch_salt: true
    }
  ];

  // Hard locality: domain-encrypted clinical notes domain.
  ClinicalNotes enclave_notes = 5 [
    (protoarc.sieve) = {
      use_classes: ["enclave_notes"]
      require_epoch_salt: true
    }
  ];
}

message PatientIdentity {
  string legal_name = 1;
  string national_id = 2;
  string region_code = 3;
}

message ClinicalNotes {
  string summary = 1;
  bytes encrypted_attachment = 2;
}

// Soft locality: interleaved under PatientRecord in the global_public domain.
message Prescription {
  option (padb.table) = {
    table_id: 2
    interleave_in_parent: "PatientRecord"
    primary_key: ["tenant_id", "patient_id", "rx_id"]
    default_domain: "global_public"
  };

  uint64 tenant_id = 1;
  uint64 patient_id = 2;
  uint64 rx_id = 3;
  uint32 drug_code = 4;
  uint64 prescribed_at_ns = 5;
}
```

### Physical Key Layout and Row Representation

- **Key encoding:** Every row key is an `OrderedKey` constructed from big-endian fixed-width components:
  - Root table (`PatientRecord`): `[group_id: u16][tenant_id: u64][patient_id: u64][record_tag = 0x00]`
  - Interleaved child (`Prescription`): `[group_id: u16][tenant_id: u64][patient_id: u64][record_tag = 0x01][rx_id: u64]`
  - Notice that a prefix scan on `[group_id][tenant_id][patient_id]` returns the patient's `global_public` row immediately followed by all of their prescriptions in ascending `rx_id` order — from a single split.
- **Plane projection on write:** Each hard domain listed in `UseClassSieve` stores its own split keyspace for the entity's key. Writing `PatientRecord` splits the message into three canonical `ProtoNode` subtrees:
  - Domain `global_public` stores fields 1–3 plus cold `DomainRef` stubs (or salted commitments) for fields 4 and 5.
  - Domain `eu_residency` stores `PatientIdentity` under the same logical key inside `eu_residency`'s splits.
  - Domain `enclave_notes` stores `ClinicalNotes` inside `enclave_notes`'s `EncryptedBlockStore`-backed splits.
- **Zero-touch edits across planes:** Updating `cohort_flags` writes only to the `global_public` split (1 split, 0 EU or enclave writes). Updating `ClinicalNotes` writes only to the `enclave_notes` split and, when the `global_public` row pins a cross-domain commitment, updates that commitment only if the caller requests cross-domain atomic anchoring; otherwise per-plane Cuts advance independently, matching ProtoArc's `CutBoundDerivedIndex` model.

---

## 5. Time, Splits, Consensus, and Transactions

### 5.1 Pluggable TrueTime-Style Clock

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub u64); // monotonic logical/wall nanoseconds

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimestampBounds {
    pub earliest: Timestamp,
    pub latest: Timestamp,
}

pub trait Clock: Send + Sync {
    fn now(&self) -> TimestampBounds;
    fn wait_until_after(&self, ts: Timestamp);
}
```

`SimClock` implements `Clock` with configurable bounded uncertainty `epsilon_ns`. Setting `epsilon_ns = 0` gives instant deterministic unit tests; setting `epsilon_ns = 5_000_000` (5 ms) exercises real commit-wait and bounded-stale reads.

### 5.2 Split State and Manifest Anchoring

Each replica of a split owns a ProtoArc `StorageProvider` (for example `ProtectedSlabProvider`, `FjallProvider`, `MemProvider`, or `EncryptedBlockStore` wrapping one of them).

Every committed version of a split is persisted atomically in one `WriteTransaction`:

1. Stage dirty `PA3B` (`OrderedProtoMap`) and `PA3M` (`ProtoNode`) blocks via `put_block`, attaching each block's `LocalityHint`.
2. Publish a `PublishedManifest` named `split/{split_id}/cut/{commit_ts:020}` whose `pinned_roots` contains `[split_root]` and whose `payload` records `(commit_ts, split_prefix, parent_cut_ts)`.
3. Update the split's head pointer manifest `split/{split_id}/head` via optimistic `cas_manifest`, retaining prior cuts within the configured MVCC GC retention window.
4. Commit with `SyncMode::Synced` before acknowledging the consensus log entry.

### 5.3 Single-Split Write Fast Path

When a transaction touches keys within a single split S (and a single hard domain):

1. Client sends staged `FieldDiff` / `OrderedDelta` operations to S's leader.
2. Leader validates hard-locality placement and optimistic read versions (or acquires local row locks).
3. Leader plans the O(|delta| · log₁₆ N) modified `PA3B` cold spine once via `OrderedIndexCatalog::plan_delta_with_leaf_children` (never holding a full hot `OrderedProtoMap` in RAM), producing a pre-encoded `ColdOrderedPatch`, new `split_root`, and O(1) pinned-root entity GC edges.
4. Leader assigns `commit_ts = max(clock.now().latest, last_commit_ts + 1)`, replicates the `ColdOrderedPatch` and dehydrated entity blocks through S's consensus replicas, and executes `clock.wait_until_after(commit_ts)` before releasing locks and returning the receipt.
5. **No other split is contacted, and no global root is computed.**

### 5.4 Multi-Split Atomic Transactions (2PC)

When a transaction spans multiple splits (either across key ranges within one domain or atomically across two hard domains):

1. **Buffer phase:** The client's `PaDbWriteTx` accumulates dirty mutations grouped by `(PlacementDomain, SplitId)` and verifies caller write authorization for every touched domain before sending any RPC.
2. **Prepare phase:** One participating split acts as coordinator; every participating split runs a local consensus round that:
   - Acquires row locks (wound-wait deadlock prevention by transaction timestamp) and checks read-set conflicts.
   - Stages its newly dehydrated blocks into its local `StorageProvider` and publishes a prepare manifest `split/{split_id}/tx/{tx_id}` with those uncommitted block roots anchored in `PublishedManifest::delivery_roots`.
   - Crucially, anchoring prepared blocks in `delivery_roots` guarantees that a crash followed by `reclaim_unreachable` can never garbage-collect prepared blocks before 2PC resolves.
   - Replies with `prepare_ts = max(clock.now().latest, last_ts + 1)`.
3. **Commit phase:** The coordinator computes `commit_ts = max(all prepare_ts, clock.now().latest)`, commits the coordinator decision through its consensus group, performs commit-wait `clock.wait_until_after(commit_ts)`, replies to the client, and asynchronously instructs participants to promote their prepared blocks into a split cut at `commit_ts` and delete `split/{split_id}/tx/{tx_id}`.
4. **Abort phase:** If any participant fails validation, authorization, or hard-locality checks, the coordinator logs Abort and participants delete their `tx/{tx_id}` prepare manifests so subsequent reclamation frees staged blocks.

### 5.5 Lock-Free Snapshot Reads and Safe Time

Each replica maintains `t_safe = min(t_consensus_safe, t_prepared_min)`, where `t_consensus_safe` is the highest timestamp guaranteed not to see future consensus commits and `t_prepared_min` is the minimum `prepare_ts` among locally prepared, undecided 2PC transactions (minus 1).

Reading split S at `t_read`:

- Wait until `t_read <= replica.t_safe` (immediate for bounded-stale reads where `t_read` is already in the past).
- Open an immutable `SnapshotView` on the replica's `StorageProvider`.
- Look up the highest published split cut with `commit_ts <= t_read`.
- Serve point reads, range scans, and lazy path hydration directly from that `SnapshotView` with zero locks and zero coordination with writers.

### 5.6 Dynamic Split and Merge

When a split S owning byte prefix `P` grows past `split_threshold_bytes` (or exceeds write QPS):

1. S chooses a child byte-prefix partition (for example subdividing `P` into non-empty sub-prefixes `P || b` along the split's actual key distribution, or partitioning its 16 top-level nibble/byte subtrees into two contiguous ranges of byte prefixes).
2. S replicates a `SplitIntent` record at timestamp `t_split`, freezes writes to `P` after `t_split`, exports each child sub-prefix's reachable block closure into the new child split groups (inside the **same** `PlacementDomain` — never crossing hard domains), and updates the Placement Catalog atomically.
3. Readers with `t_read < t_split` continue reading S's historical cut; readers with `t_read >= t_split` route to the child splits.
4. Merging cold adjacent sibling splits reverses the flow under the same `t_merge` handoff.

---

## 6. No Mandatory Global Root, Many Optional Roots

In PaDB, a `TreeHash` is never a mandatory global synchronization point. It is a composable commitment that callers mint at whatever granularity and cadence they actually need.

### 6.1 Optional Root Scopes

At any snapshot timestamp `t_read`, a caller holding authorized capabilities may request any supported scope via `snap.mint_root(scope, alg)`. The runnable reference crate ships four scopes (`Entity`, `Split`, `Domain`, and `Global`) and exposes range and 2D Morton box proving directly on `Domain` cuts (`prove_range` and `prove_morton_box_2d`); a fifth dedicated `Range` sub-cut scope can be layered on the same `fold_cold_roots` primitive when a deployment wants scoped range manifests:

| Scope | What it commits | Work required to mint | Proof types supported |
|---|---|---|---|
| `RootScope::Entity` | One entity's `ProtoNode` subtree in `domain` | O(1) — already committed on the split | `FieldProof`, `FieldByteRangeProof`, `KeyedMapAbsenceProof` |
| `RootScope::Split` | One split's `OrderedProtoMap` over its prefix range | O(1) — already committed in the split's `PAM1` manifest | `OrderedRangeProof`, `FieldProof` |
| `RootScope::Domain` | All keys in hard domain `domain` at `t_read` | O(S_D) 32-byte split roots via `fold_cold_roots` (zero row scans) | Canonical `OrderedRangeProof`, `MortonBoxProof<2>`, `FieldProof`, absence proofs |
| `RootScope::Range` (optional extension) | Splits intersecting `[start, end)` in `domain` | O(S_range) 32-byte split roots | `OrderedRangeProof`, scoped audit Cuts |
| `RootScope::Global` | Multi-domain Cut root over the requested domains | O(sum S_D) split roots folded into cold domain handles | Cross-domain audit Cuts; per-domain proofs chain into the Cut |

Every minted root is an ordinary ProtoArc `TreeHash` (`PA3B` / `PA3M`), so every proof serialized into a `ProofEnvelope` verifies offline with protoarc-rule or in browsers/edge workers with protoarc-wasm.

### 6.2 Split-Invariant Canonical Roots via OrderedProtoMap

A common pitfall in sharded Merkle databases is making the root hash depend on physical tablet boundaries: splitting a hot tablet changes the root even when no logical row changed. PaDB avoids this by aligning splits on **byte-prefix boundaries** of ProtoArc's canonical 16-way nibble-radix `OrderedProtoMap` (`PA3B`).

Each split owning byte prefix `P` (length `2m` nibbles) stores every local key `k` with `P` stripped (`suffix = &k[P.len()..]`) inside a standard `OrderedProtoMap`. Because each `PA3B` node hashes its compressed `FIELD_PATH_NIBBLES` (field 1), optional `FIELD_VALUE` (field 2), and 16 child subtree `TreeHash`es (fields 16–31):

1. Every split's `split_root` is already the exact canonical `PA3B` digest of the radix subtree rooted at `P` (modulo path compression when sibling prefixes are empty).
2. To mint `RootScope::Domain { domain }` at `t_read`, the folder collects the `(prefix_bytes, split_root)` pair for every non-empty split in `domain` (just 32 bytes plus the prefix per split — never reading row payloads).
3. Folding those pairs bottom-up along the nibble trie:
   - Whenever an internal nibble node has two or more non-empty children (or a value at its exact prefix plus at least one child), the folder emits a `PA3B` node referencing each child's `split_root` directly as a cold `TreeHash` — zero block reads into the split.
   - Whenever deletes leave an internal nibble node with exactly one non-empty child split, the Patricia collapse rule reads only the single root block of that child split and prepends the collapsed prefix nibbles to its `FIELD_PATH_NIBBLES`.
4. **Invariance theorem:** The resulting `TreeHash` is bit-for-bit identical to inserting all live `(key, value)` pairs of `domain` at `t_read` into a single unsplit `OrderedProtoMap`. Splitting a hot tablet into 4 or 16 sub-tablets, or merging cold tablets back together, does not change `domain_root` by a single bit.

> Note on arbitrary non-radix splits: If a deployment ever requires arbitrary non-prefix cut keys `[start_key, end_key)` (for example exact median-row splits), PaDB can still mint a two-level Cut directory (`OrderedProtoMap<start_key, SplitDescriptor>`) where entity proofs remain invariant while the directory root tracks the split epoch. Byte-prefix radix splits are the default because they give full split invariance with zero format changes.

### 6.3 Asynchronous Epoch Root Rollers

Because minting a domain, tenant, or global root is read-only and lock-free over historical snapshot timestamps `t_epoch`, clusters can run zero, one, or many independent background **Root Rollers**:

- Tenant compliance roller: mints `RootScope::Range { domain: "eu_residency", prefix: tenant_id }` every 5 seconds and publishes it as a `PublishedManifest`.
- Public audit roller: mints `RootScope::Domain { domain: "global_public" }` every 60 seconds and anchors the 32-byte root externally (for example to a transparency log or DA layer).
- Global checkpoint roller: mints `RootScope::Global` hourly as a cold-child Cut across domains.

Writers never wait on any roller. Rollers never block writers.

---

## 7. Developer API: Retaining ProtoArc's Surface

A developer who already knows ProtoArc's single-node API should feel immediately at home in PaDB.

### Side-by-Side Comparison

The runnable reference implementation exposes inherent methods on `PaDb`, `PaDbSnapshot`, `PaDbEntity`, `PaDbWriteTx`, and `RootedCut` that mirror ProtoArc's single-node traits directly (and align with the target `ProtoTree` / `RootedTree` / `ProvableTree` trait adapters once the ProtoArc 1.0 hooks land):

| Operation | Single-node ProtoArc (0.9.2) | PaDB (examples/padb/) |
|---|---|---|
| Open store | `ProtectedSlabProvider::open(path)` | `PaDb::open(cluster_config)` |
| Pinned snapshot | `provider.snapshot()` (`SnapshotView`) | `db.snapshot(&auth)`, `db.snapshot_at(ts, &auth)`, `db.snapshot_bounded_stale(staleness, &auth)` |
| Read entity field | `arc.get(&path)` (`ProtoTree`) | `entity.get(&path)` (authorized planes hydrated, unauthorized planes return `EntityFieldView::WithheldStub`) |
| Speculative branch | `let branch = arc.fork(&diff)?;` | `let branch = entity.fork(&diff)?;` (in-memory `ProtoArc` COW, 0 RPCs) |
| Spatial / ordered query | `query_morton_box(&cold_view, &qbox, max_ranges)` | `snap.query_morton_box_2d(domain, &qbox, max_ranges)` (routed only to overlapping splits) |
| Atomic commit | `let mut tx = provider.begin_write()?; ... tx.commit(Synced)?` | `let mut tx = db.begin_write(&auth)?; ... tx.commit(Synced)?` (1-split fast path or 2PC) |
| Root and proofs | `arc.try_tree_hash()?`, `arc.prove(&path)?` | `let cut = snap.mint_root(scope, &alg)?; cut.prove_field(&path, &alg)?`, `cut.prove_morton_box_2d(&qbox, max_ranges, &alg)?`, `cut.prove_range(start, end, &alg)?` |
| Closure integrity audit | `verify_closure(roots, Some(RedactionMode::None), load)` | `db.verify_split_closures(domain, &auth)` |
| Dynamic hash demand | `OrderedIndexCatalog::register_index` | `db.register_index_demand(domain, &kec, &auth)` / `db.release_index_demand(domain, alg_id)` |
| Change watches | `watch_set.match_diff(&diff)` | `watch_set.match_diff(&commit_event.diff)` |

### Core Rust Surface

```rust
/// Mandatory hard placement boundary (never ignored, always fail-closed).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlacementDomain(pub String);

/// Caller capabilities for a snapshot or write transaction.
#[derive(Clone, Debug, Default)]
pub struct AuthContext {
    pub allowed_domains: BTreeSet<PlacementDomain>,
    pub domain_keys: BTreeMap<PlacementDomain, ClassEpochKey>,
}

/// Optional root scopes mintable from any consistent snapshot without blocking writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootScope {
    Entity {
        domain: PlacementDomain,
        table_id: u16,
        key: OrderedKey,
    },
    Split {
        domain: PlacementDomain,
        split_id: SplitId,
    },
    Domain {
        domain: PlacementDomain,
    },
    Range {
        domain: PlacementDomain,
        start: OrderedKey,
        end: OrderedKey,
    },
    Global {
        domains: Vec<PlacementDomain>,
    },
}

impl PaDb {
    pub fn open(config: ClusterConfig) -> Result<Self, PaDbError>;

    /// Externally consistent snapshot at `clock.now().latest`.
    pub fn snapshot(&self, auth: &AuthContext) -> Result<PaDbSnapshot, PaDbError>;

    /// Historical or bounded-stale snapshot at an explicit timestamp.
    pub fn snapshot_at(&self, ts: Timestamp, auth: &AuthContext) -> Result<PaDbSnapshot, PaDbError>;

    /// Bounded-stale local follower snapshot (`now - max_staleness`).
    pub fn snapshot_bounded_stale(
        &self,
        max_staleness_ns: u64,
        auth: &AuthContext,
    ) -> Result<PaDbSnapshot, PaDbError>;

    /// Begin an atomic single-split or multi-split write transaction.
    pub fn begin_write<'a>(&'a self, auth: &AuthContext) -> Result<PaDbWriteTx<'a>, PaDbError>;
}

// `PaDbSnapshot` implements `SnapshotView` (scoped to `auth`) and `OrderedReader`.
impl PaDbSnapshot {
    pub fn read_ts(&self) -> Timestamp;

    /// Lazy multi-plane handle implementing `ProtoTree`.
    /// Fields in domains absent from `auth` appear as `ValueView::Stub` with zero store reads.
    pub fn entity(&self, table_id: u16, pk: &OrderedKey) -> Result<PaDbEntity, PaDbError>;

    /// Mint a canonical ProtoArc root for any authorized scope at `self.read_ts()`.
    pub fn mint_root(&self, scope: RootScope) -> Result<RootedCut, PaDbError>;
}

// `PaDbEntity` implements `ProtoTree`:
// - `get` / `get_many` lazily hydrate only touched paths in authorized domains.
// - `fork(&FieldDiff)` performs local O(depth) `ProtoArc` copy-on-write with zero RPCs.

// `RootedCut` implements `RootedTree` and `ProvableTree`:
// - `root_hash(&alg)` returns the canonical `TreeHash`.
// - `prove(&path)`, `prove_range(start, end)`, `prove_map_absence(...)` return standard
//   `protoarc-rule` proofs serializable as `ProofEnvelope`.

// `PaDbWriteTx` implements `WriteTransaction` + `OrderedWriter`, plus typed entity staging:
impl<'a> PaDbWriteTx<'a> {
    pub fn stage_entity(
        &mut self,
        table_id: u16,
        pk: &OrderedKey,
        entity: &PaDbEntity,
    ) -> Result<(), PaDbError>;

    pub fn apply_diff(
        &mut self,
        domain: &PlacementDomain,
        table_id: u16,
        pk: &OrderedKey,
        diff: &FieldDiff,
    ) -> Result<(), PaDbError>;

    /// Commits via 1-split fast path or 2PC across participating splits.
    /// Never computes a global root.
    pub fn commit_padb(self, sync: SyncMode) -> Result<PaDbCommitReceipt, PaDbError>;
}
```

### Speculative Branching Over Distributed State

Because `PaDbEntity` composes directly with `ProtoArc`, speculative workflows work identically to single-node ProtoArc:

1. Open a lock-free snapshot: `let snap = db.snapshot(&auth)?;`.
2. Load a lazy entity handle: `let patient = snap.entity(PATIENT_TABLE, &pk)?;` (only the root metadata is hydrated; attachments and untouched planes remain cold).
3. Fork speculatively in memory: `let candidate = patient.fork(&diff)?;` — O(depth) structural sharing, microsecond latency, zero replica traffic, zero writes to storage.
4. Inspect or verify the candidate branch locally; discard losers for free, or stage the winner into `db.begin_write(&auth)?` and commit atomically with optimistic conflict detection against `snap.read_ts()`.

---

## 8. ProtoArc Core Trait Gaps Exposed by PaDB

PaDB runs directly on ProtoArc 0.9.2 using small domain-routing wrappers inside `examples/padb/`, while clearly identifying four strictly additive extensions remaining for ProtoArc 1.0 (Hook 5 landed in 0.9.2):

### Works Unchanged on ProtoArc 0.9.2

- All canonical block formats (`PA3M`, `PA3B`, `PA3C`, `PA3L`), redaction modes, fail-closed `verify_protoarc_block` / `verify_closure`, and protoarc-rule / protoarc-wasm verifiers.
- Cold-spine ordered index primitives: `OrderedProtoMap`, `OrderedKey`, `OrderedDelta`, `ColdOrderedPatch`, `ColdOrderedView`, `OrderedBucketCache`, `OrderedIndexCatalog` (`FunctorDemand`), `fold_cold_roots`, `FoldedBlockReader`, `prove_cold_range`, `prove_cold_morton_box`, `OrderedReader`, `OrderedWriter`, and `OrderedRangeProof`.
- `PublishedManifest` (`PAM1`), including `delivery_roots` for crash-safe 2PC prepared block holds and `reclaim_unreachable`.
- `ProtoTree`, `RootedTree`, `ProvableTree`, `ValueView`, `FieldDiff`, `ProtoDraft`, `HydrationDemand`, `hydrate_region_with`, `RegionMask`, `WatchSet`, and `ProofEnvelope`.
- `UseClassSieve`, `ClassEpochKey`, `EpochSaltKey`, `SaltedRecordTree`, `EncryptedBlockStore`, `RemoteBlockStore`, `ProtectedSlabProvider`, `RedbProvider`, `SqliteProvider`, `FjallProvider`, `MemProvider`, and `ShardedBlockStore`.

### Five Additive Extensions (1 Shipped in 0.9.2, 4 Proposed for 1.0)

1. **Separate hard placement domains from soft locality hints (proposed for 1.0).**
   - Mark `LocalityHint` as `#[non_exhaustive]` and add a mandatory `domain: PlacementDomain` (defaulting to a single default domain for single-node callers) to `BorrowedBlock` and `BlockWriter::try_retain`.
   - Scope `SharedBlockPool` and `reclaim_unreachable` by domain so cross-domain deduplication is impossible by construction.
2. **Context-aware block reads (proposed for 1.0).**
   - Add defaulted `get_with_context(&hash, &BlockContext)` and `get_many_with_context` methods to `BlockReader` and `RemoteBlockTransport` (defaulting to `get` / `get_many` for existing implementations). Routed and sharded providers use `(domain, hint)` to target the exact split or slab without broadcasting.
3. **Plane-boundary enforcement during dehydration (proposed for 1.0).**
   - Allow `dehydrate_into_tx` to accept an optional `PlacementPolicy` derived from `UseClassSieve` so dehydration automatically forces a cold `DomainRef` (or epoch-salted stub) at every hard-domain transition and refuses inline mixed-plane serialization.
4. **Pluggable shard routing on sharded block stores (proposed for 1.0).**
   - Replace hardcoded 2-byte digest-prefix routing on `ShardedBlockStore` with a `ShardRouter` trait so callers can route by `(PlacementDomain, LocalityHint.key_prefix)` for soft key-range locality while preserving digest-prefix routing as the default.
5. **Cold-spine ordered mutations and prefix-root folding (shipped in ProtoArc 0.9.2).**
   - Shipped in ProtoArc 0.9.2 as `fold_cold_roots`, `FoldedBlockReader`, `prove_cold_range`, `prove_cold_morton_box`, `OrderedDelta::commit_cold_into_tx`, `ColdOrderedPatch`, `ColdOrderedView::with_cache` (`OrderedBucketCache`), and `OrderedIndexCatalog` (backed by `FunctorDemand`), exposing split-invariant domain roots, cold-spine O(|delta| · log₁₆ N) index mutations, and offline proofs as first-class library primitives.

Hooks 1–4 remain proposed for ProtoArc 1.0; `examples/padb/` enforces them locally in [locality.rs](src/locality.rs) and [split.rs](src/split.rs) while delegating hook 5 and closure verification directly to ProtoArc 0.9.2 core.

---

## 9. Verification Matrix and Shipped Acceptance Suite

Every core invariant is verified by automated tests in `examples/padb/tests/` and `examples/padb/src/db.rs` (`cargo test -p protoarc-padb-example`):

### Hard Locality Tests ([tests/hard_locality.rs](tests/hard_locality.rs))

- **Fail-closed domain routing and zone enforcement (H1–H2):** Writing an `eu_residency` or `enclave_notes` field without authority, routing a block across physical domain stores, or opening a replica outside its allowed zones fails with `PaDbError::HardLocalityViolation` and writes 0 blocks.
- **Zero cross-domain deduplication (H3):** Identical payloads in two domains stay physically disjoint; `try_retain_in_domain` in domain B returns `false` for hashes stored only in domain A.
- **Zero unauthorized store reads (H2):** Reading a multi-plane `GeoRecord` with `public`-only `AuthContext` returns `EntityFieldView::WithheldStub` for restricted planes while asserting 0 reads on `eu_residency` and `enclave_notes`.
- **Domain AEAD authentication and bucket-cache isolation:** Wrong `ClassEpochKey` credentials fail closed even after a valid caller warms the snapshot path, because encrypted domains never share an `OrderedBucketCache` across snapshots.
- **Mixed-plane inline refusal and epoch-salted boundaries (H4):** Writing a node with inline fields from another hard domain fails with `PaDbError::MixedPlaneInlineBlock`, and cross-domain boundary commitments verify via `verify_salted_leaf_proof`.
- **Independent crypto-shredding (H5):** `shred_domain("enclave_notes")` destroys the domain key and manifests permanently while `public` and `eu_residency` remain readable and provable via protoarc-rule.

### Soft 2D Morton Locality Tests ([tests/soft_locality_morton.rs](tests/soft_locality_morton.rs))

- **2D Morton spatial box pruning and shard affinity (S1, S3):** Localized 2D bounding-box queries across 4 dynamically split tablets touch only overlapping splits and a bounded subset of the 16 4x4 spatial tile soft-shard buckets.
- **Bounded-stale local follower reads (S4):** Opening `snapshot_bounded_stale` from a matching `caller_zone` serves reads from same-zone followers with zero leader RPCs while respecting undecided 2PC `prepare_ts` safe-time fences.
- **Zero-RPC speculative COW forks:** `PaDbEntity::fork(&diff)` clones locally in memory without mutating persisted snapshots or issuing replica I/O.

### Transactions, Dynamic Splits, Roots, and Closure Integrity ([tests/splits_tx_and_roots.rs](tests/splits_tx_and_roots.rs), [src/db.rs](src/db.rs))

- **Single-split fast path:** 100 single-split writes record 0 2PC commits and 0 global root computations.
- **External consistency under clock skew:** With 5 ms `SimClock` epsilon, 2PC writes execute TrueTime commit-wait and are immediately visible to subsequent snapshots.
- **2PC crash recovery and GC safety:** Injecting crash reopen + `reclaim_unreachable` after `prepare_2pc_only` preserves prepared blocks pinned in `PublishedManifest::delivery_roots`; committing promotes them cleanly while aborting allows full reclamation.
- **Leader failover:** `failover_split_leader` elects a healthy replica without losing committed cuts.
- **Dynamic split and merge bit-for-bit invariance across SHA-256, BLAKE3, and Keccak-256:** Randomized writes, 8-way dynamic splits, deletions, historical time-travel reads (`snapshot_at`), and tablet merges all fold via `fold_cold_roots` to roots bit-for-bit identical to a standalone unsplit `OrderedProtoMap`, with offline `MortonBoxProof<2>`, `OrderedRangeProof`, and `ProofEnvelope` verification.
- **Dynamic `FunctorDemand` backfill and release:** `register_index_demand` backfills Keccak-256 cold `PA3B` roots across active splits so subsequent folds read O(S) blocks; `release_index_demand` drops the derivation cleanly.
- **Fail-closed closure integrity (`verify_split_closures`):** Audits every active split's `PA3B` (across SHA-256, BLAKE3, Keccak-256), `PA3M`, and chunked > 4 KiB encrypted `PA3C` blocks via `protoarc::verify_closure`, and rejects single-byte block tampering fail-closed.

---

## 10. Shipped Crate Layout

```text
examples/padb/
  README.md                     # Quick-start overview and runnable commands
  SPEC.md                       # This specification
  Cargo.toml                    # protoarc-padb-example (depends on protoarc 0.9.2 + storage providers for benches)
  build.rs                      # Compiles proto/padb_geo_ledger.proto via protoarc-codegen
  proto/
    padb_geo_ledger.proto       # Multi-plane GeoRecord schema with protoarc.sieve annotations
  src/
    lib.rs                      # Public re-exports (PaDb, AuthContext, RootScope, SplitGroup, SimClock)
    clock.rs                    # Clock trait, Timestamp/TimestampBounds, and deterministic SimClock
    locality.rs                 # PlacementDomain, DomainPolicy, DomainReplicaStore, AEAD + soft-shard counters, sieve decomposition
    split.rs                    # SplitGroup, OrderedIndexCatalog + ColdOrderedPatch commits, 2PC delivery_roots, split/merge helpers
    db.rs                       # PaDb coordinator, PaDbSnapshot, PaDbWriteTx, PaDbEntity, RootedCut, verify_split_closures
  examples/
    geo_ledger_demo.rs          # End-to-end walkthrough: 3 planes, 256 records, 4 splits, follower box query, Keccak-256 demand, verify_closure, shredding
    padb_bench.rs               # 3-track release benchmark (0.9.2 cold-spine vs 0.9.1 hot, PaDB vs BTreeMap/SQLite/Redb/Fjall, 8-split fold & proofs)
  tests/
    hard_locality.rs            # H1-H5 disclosure-plane isolation, domain key & bucket-cache checks, crypto-shredding
    soft_locality_morton.rs     # S1-S4 2D Morton box pruning, soft shard clustering, bounded-stale follower reads, COW forks
    splits_tx_and_roots.rs      # 1-split fast path, commit-wait, 2PC crash-GC, failover, 8-split invariance, FunctorDemand, verify_split_closures
```
