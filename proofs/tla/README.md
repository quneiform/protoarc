# ProtoArc Formal TLA+ State Machines

These six TLA+ specifications and 18 bug-injection negative controls exhaustively model-check ProtoArc's storage, arena, slab, branching, and singleflight invariants (19.57 million distinct positive states checked by TLC), complementing the Lean 4 algebraic disclosure proofs in [ProtoArcDisclosure.lean](../ProtoArcDisclosure.lean).

## Models

1. **ProtoArcCasArena** (`ProtoArcCasArena.tla`)
   - Models CasArena (`crates/protoarc-tree/src/arena.rs`) with a unified slot reference count across fork holds, promotion holds, and live parent-slot holds; atomic bottom-up slot installation; fail-closed retention with cold-child checks; generation-qualified slot IDs; non-escaping epoch scopes; concurrent promote/discard/abort; and persistent-base reclamation.
   - Invariants: RefCountConsistent, NoStaleSlotABA, NoDanglingLiveClosure, EpochIsolation, ZeroLeakAtQuiescence.
   - Negative controls: BugColdChild, BugBaseGcRace, BugZombieBasePin.

2. **ProtoArcStorageLifecycle** (`ProtoArcStorageLifecycle.tla`)
   - Models StorageProvider (`crates/protoarc-tree/src/provider.rs`) unified around volatile snapshot holds and durable manifest pinned/delivery holds, physical read guards, buffered vs. synced transactions, closed-index GC, durable outbox obligations, online slab compaction/unlinking, and crash recovery.
   - Invariants: NoUseAfterUnmap, SnapshotReachability, AtomicCrashRecovery, DurableOutboxReachability.
   - Negative controls: BugReadGuard, BugIdleSnap, BugVolatileOutbox.

3. **ProtoArcSealedWalPasg** (`ProtoArcSealedWalPasg.tla`)
   - Models MmapProtectedSlab and ProtectedSlabProvider (`protected_slab.rs`, `protected_slab_provider.rs`): active WAL chunk frames, PMWD single-fsync incremental metadata deltas, buffered vs. synced commits and checkpoint draining of pending unreclaimed sets, PASG v2 mmapped global index with post-open delta overlay, online compaction ordering (retiring index before unlinking slab), and closed-index non-resurrection across crashes.
   - Invariants: RecoveryMatchesDurable, NoUseAfterUnmap, NoZombieResurrection.
   - Negative controls: BugStalePasg, BugPrematureUnlink, BugWalResurrect, BugClearWalWithPmwd, BugDropPendingUnreclaimed.

4. **ProtoArcOrderedIndex** (`ProtoArcOrderedIndex.tla`)
   - Models native secondary ordered indexes (such as Redb's ordered table) against canonical ordered ProtoArc maps across atomic write transactions, buffered/synced durability, MVCC snapshot range scans, and crash recovery.
   - Invariants: IndexMatchesCanonical, SnapshotOrderedConsistency.
   - Negative controls: BugNonAtomic, BugLiveRead.

5. **ProtoArcMemoryBranch** (`ProtoArcMemoryBranch.tla`)
   - Models structurally shared MemProvider persistent-map block and edge indexes (`fork_blocks` and `branch_head`): snapshot-derived child crash-recovery baselines even when the parent committed buffered state, synced initial child manifest publication, explicit-edge and self-describing DAG closure preservation, and independent parent/child reclamation.
   - Invariants: BranchIsolationAndClosure, ChildInitialCutCrashSafe, SnapshotIsolation.
   - Negative controls: BugEmptyForkSynced, BugBufferedBranchManifest, BugOmitExplicitEdges.

6. **ProtoArcRegionSingleflight** (`ProtoArcRegionSingleflight.tla`)
   - Models DerivedCache and RegionMemoStore (`crates/protoarc-tree/src/functor.rs`): per-key singleflight coalescing, pointer-guarded in-flight slot removal, RAII wakeup on leader error or panic, concurrent cut pinning/releasing, and bounded-LRU eviction respecting active cut pins.
   - Invariants: PinSafety, PinCountConsistent, SingleflightExclusivity, NoStrandedWaiters.
   - Negative controls: BugLruIgnoresCutPins, BugGuardNoWake.

## Running the Suite

```bash
python3 proofs/tla/check_all.py /path/to/tla2tools.jar
```
