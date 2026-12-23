# ProtoArc 0.5 Formal TLA+ State Machines

These TLA+ specifications model-check ProtoArc 0.5's simplified `Hold`, single-refcount
`CasArena`, closed-index GC, durable outbox retention, and crash-recovery state machines
(complementing the algebraic disclosure proofs in `../ProtoArcDisclosure.lean`).

## Models

1. **`ProtoArcCasArena.tla`** (`ProtoArcCasArena_Exhaustive.cfg`, `ProtoArcCasArena.cfg`)
   - Models `CasArena` with a **single unified `slotRefs`** counter (fork holds + promotion
     holds + live parent-slot holds), atomic bottom-up slot installation, fail-closed
     `try_retain` (with Cold-child verification), downward-closed `baseHold` (`SnapshotPin`),
     generation-qualified `SlotId`, strict non-escaping `EpochScope`, concurrent `Promote` /
     `Discard` / `Abort`, and concurrent persistent-base reclamation.
   - Safety invariants: `RefCountConsistent`, `NoStaleSlotABA`, `NoDanglingLiveClosure`,
     `EpochIsolation`, `ZeroLeakAtQuiescence`.
   - Negative bug-reproduction configs:
     - `ProtoArcCasArena_BugColdChild.cfg` (disables Cold-child verification)
     - `ProtoArcCasArena_BugBaseGcRace.cfg` (disables `baseHold` on base `contains`)
     - `ProtoArcCasArena_BugZombieBasePin.cfg` (holds raw uncompacted `baseBlocks` instead of downward-closed `Closure(basePubRoots)`)

2. **`ProtoArcStorageLifecycle.tla`** (`ProtoArcStorageLifecycle.cfg`)
   - Models `StorageProvider` unified around **Hold** (volatile `SnapshotView` holds + durable
     `PublishedManifest` `pinned_roots` & `delivery_roots` holds), physical `ReadGuard` /
     `SlabPin`, `WriteTransaction` (`Buffered` vs. `Synced`), **closed-index GC**
     (`indexLive`), durable outbox delivery obligations (`outboxPending`), online slab
     compaction/unlinking, and `CrashAndRecover` at arbitrary steps.
   - Safety invariants: `NoUseAfterUnmap`, `SnapshotReachability`, `AtomicCrashRecovery`,
     `DurableOutboxReachability`.
   - Negative bug-reproduction configs:
     - `ProtoArcStorageLifecycle_BugReadGuard.cfg` (unlinks retired slab ignoring `ReadGuard`s)
     - `ProtoArcStorageLifecycle_BugIdleSnap.cfg` (compacts ignoring idle `SnapshotView` holds)
     - `ProtoArcStorageLifecycle_BugVolatileOutbox.cfg` (protects durable outbox only with a volatile `SnapshotView` hold — fails `DurableOutboxReachability` after crash + compaction)

3. **`ProtoArcSealedWalPasg.tla`** (`ProtoArcSealedWalPasg.cfg`)
   - Models `MmapProtectedSlab` v2 `active.wal` (`sync_active()`, torn-tail tolerance, idempotent
     replay), `PASG` (`global.idx`) monotonic slab-stamp validation & stale-cache rebuild,
     multi-step online physical slab compaction (`target` committed before `victim` retired,
     `UnlinkIdx` before `UnlinkBin`, `ReadGuard`-safe deferred unlink), and closed-index
     non-resurrection across crashes.
   - Safety invariants: `RecoveryMatchesDurable`, `NoUseAfterUnmap`, `NoZombieResurrection`.
   - Negative bug-reproduction configs:
     - `ProtoArcSealedWalPasg_BugStalePasg.cfg` (trusts stale `global.idx` after crash)
     - `ProtoArcSealedWalPasg_BugPrematureUnlink.cfg` (unlinks `victim.idx` before `target.idx` syncs)
     - `ProtoArcSealedWalPasg_BugWalResurrect.cfg` (WAL replay ignores closed-index `durReclaimed`)

4. **`ProtoArcOrderedIndex.tla`** (`ProtoArcOrderedIndex.cfg`)
   - Models native secondary ordered index (`ORDERED_IDX` / `OrderedReader` in
     `protoarc-store-redb`) vs. canonical `OrderedProtoMap` across atomic `WriteTransaction`s,
     `Buffered`/`Synced` durability, MVCC `SnapshotView` range scans, and `CrashAndRecover`.
   - Safety invariants: `IndexMatchesCanonical`, `SnapshotOrderedConsistency`.
   - Negative bug-reproduction configs:
     - `ProtoArcOrderedIndex_BugNonAtomic.cfg` (commits canonical map without updating ordered index)
     - `ProtoArcOrderedIndex_BugLiveRead.cfg` (reads live ordered index instead of snapshot MVCC view)

## Running TLC

```bash
JAVA=${JAVA:-/opt/homebrew/opt/openjdk/bin/java}
TLA_JAR=${TLA_JAR:-tla2tools.jar}

"$JAVA" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC -workers auto -deadlock \
  -config ProtoArcCasArena_Exhaustive.cfg ProtoArcCasArena.tla

"$JAVA" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC -workers auto -deadlock \
  -config ProtoArcStorageLifecycle.cfg ProtoArcStorageLifecycle.tla

"$JAVA" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC -workers auto -deadlock \
  -config ProtoArcSealedWalPasg.cfg ProtoArcSealedWalPasg.tla

"$JAVA" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC -workers auto -deadlock \
  -config ProtoArcOrderedIndex.cfg ProtoArcOrderedIndex.tla
```
