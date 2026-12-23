----------------------- MODULE ProtoArcOrderedIndex -----------------------
(*
 * Formal TLA+ state machine for ProtoArc 0.5.6 native secondary ordered index
 * (`OrderedReader` / `ORDERED_IDX` in `protoarc-store-redb`) vs. canonical
 * `OrderedProtoMap` committed in `PublishedManifest`:
 *
 *   - Verifies that native ordered range / predecessor / successor / boundary
 *     queries on `OrderedReader` always return the EXACT same key-value set as
 *     walking the canonical ProtoArc tree across:
 *       * atomic `WriteTransaction` inserts, overwrites, and deletes,
 *       * `SyncMode::Buffered` vs. `SyncMode::Synced`,
 *       * concurrent MVCC `SnapshotView` range scans,
 *       * arbitrary-step `CrashAndRecover`.
 *
 *   - Negative bug flags:
 *       * `BUG_NONATOMIC_INDEX_UPDATE`: commits canonical map without updating
 *         the native ordered index in the same transaction.
 *       * `BUG_INDEX_READS_LIVE_NOT_SNAP`: serves `OrderedReader` from live DB
 *         instead of the snapshot's MVCC ReadTransaction.
 *)

EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Keys,       \* Ordered 1D keys (e.g., 1..3)
    Values,     \* Abstract values (e.g., {"v1", "v2"})
    Snaps,      \* Active MVCC SnapshotView IDs (e.g., {"s1", "s2"})
    MaxGen,     \* Bound on generation counter
    BUG_NONATOMIC_INDEX_UPDATE,
    BUG_INDEX_READS_LIVE_NOT_SNAP

NONE == "NONE"

VARIABLES
    \* Canonical OrderedProtoMap state (memory vs durable Synced watermark)
    memGen,     \* 0..MaxGen
    durGen,     \* 0..MaxGen
    canonMem,   \* [Keys -> Values \cup {NONE}]
    canonDur,   \* [Keys -> Values \cup {NONE}]

    \* Native secondary ordered index (`ORDERED_IDX`)
    idxMem,     \* [Keys -> Values \cup {NONE}]
    idxDur,     \* [Keys -> Values \cup {NONE}]

    \* Active MVCC SnapshotViews
    snapActive, \* [Snaps -> BOOLEAN]
    snapCanon,  \* [Snaps -> [Keys -> Values \cup {NONE}]]
    snapIdx     \* [Snaps -> [Keys -> Values \cup {NONE}]]

vars == <<memGen, durGen, canonMem, canonDur, idxMem, idxDur, snapActive, snapCanon, snapIdx>>

EmptyMap == [k \in Keys |-> NONE]

Init ==
    /\ memGen     = 0
    /\ durGen     = 0
    /\ canonMem   = EmptyMap
    /\ canonDur   = EmptyMap
    /\ idxMem     = EmptyMap
    /\ idxDur     = EmptyMap
    /\ snapActive = [sn \in Snaps |-> FALSE]
    /\ snapCanon  = [sn \in Snaps |-> EmptyMap]
    /\ snapIdx    = [sn \in Snaps |-> EmptyMap]

\* Atomic WriteTransaction updating key `k` to `v` (or deleting if `v = NONE`)
\* in Buffered or Synced mode.
CommitWrite(k, v, synced) ==
    /\ memGen < MaxGen
    /\ canonMem[k] # v
    /\ LET nextCanon == [canonMem EXCEPT ![k] = v]
           nextIdx   == IF BUG_NONATOMIC_INDEX_UPDATE THEN idxMem
                        ELSE [idxMem EXCEPT ![k] = v]
       IN
       /\ memGen'   = memGen + 1
       /\ canonMem' = nextCanon
       /\ idxMem'   = nextIdx
       /\ IF synced THEN
              /\ durGen'   = memGen + 1
              /\ canonDur' = nextCanon
              /\ idxDur'   = nextIdx
          ELSE
              UNCHANGED <<durGen, canonDur, idxDur>>
    /\ UNCHANGED <<snapActive, snapCanon, snapIdx>>

\* Explicit provider.sync() promoting Buffered canonical + ordered index together.
FlushSync ==
    /\ durGen < memGen
    /\ durGen'   = memGen
    /\ canonDur' = canonMem
    /\ idxDur'   = idxMem
    /\ UNCHANGED <<memGen, canonMem, idxMem, snapActive, snapCanon, snapIdx>>

\* Open / Drop an MVCC SnapshotView.
OpenSnapshot(sn) ==
    /\ ~snapActive[sn]
    /\ snapActive' = [snapActive EXCEPT ![sn] = TRUE]
    /\ snapCanon'  = [snapCanon  EXCEPT ![sn] = canonMem]
    /\ snapIdx'    = [snapIdx    EXCEPT ![sn] = idxMem]
    /\ UNCHANGED <<memGen, durGen, canonMem, canonDur, idxMem, idxDur>>

DropSnapshot(sn) ==
    /\ snapActive[sn]
    /\ snapActive' = [snapActive EXCEPT ![sn] = FALSE]
    /\ snapCanon'  = [snapCanon  EXCEPT ![sn] = EmptyMap]
    /\ snapIdx'    = [snapIdx    EXCEPT ![sn] = EmptyMap]
    /\ UNCHANGED <<memGen, durGen, canonMem, canonDur, idxMem, idxDur>>

\* Crash & Recover at ANY step: recovers strictly the durable Synced watermark.
CrashAndRecover ==
    /\ memGen'     = durGen
    /\ canonMem'   = canonDur
    /\ idxMem'     = idxDur
    /\ snapActive' = [sn \in Snaps |-> FALSE]
    /\ snapCanon'  = [sn \in Snaps |-> EmptyMap]
    /\ snapIdx'    = [sn \in Snaps |-> EmptyMap]
    /\ UNCHANGED <<durGen, canonDur, idxDur>>

Next ==
    \/ \E k \in Keys, v \in (Values \cup {NONE}), s \in BOOLEAN : CommitWrite(k, v, s)
    \/ FlushSync
    \/ \E sn \in Snaps : OpenSnapshot(sn) \/ DropSnapshot(sn)
    \/ CrashAndRecover

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

\* 1. Native ordered index matches canonical OrderedProtoMap in both live and durable state.
IndexMatchesCanonical ==
    /\ idxMem = canonMem
    /\ idxDur = canonDur
    /\ durGen <= memGen

\* 2. Every active MVCC SnapshotView observes identical ordered results to its canonical root.
SnapshotOrderedConsistency ==
    \A sn \in Snaps :
        snapActive[sn] =>
            LET observedIdx == IF BUG_INDEX_READS_LIVE_NOT_SNAP THEN idxMem ELSE snapIdx[sn]
            IN observedIdx = snapCanon[sn]

=============================================================================
