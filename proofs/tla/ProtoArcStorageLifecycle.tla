---------------------- MODULE ProtoArcStorageLifecycle ----------------------
(*
 * Simplified formal TLA+ state machine for ProtoArc 0.5's `StorageProvider`
 * unified around `Hold`, closed-index GC, and durable delivery retention:
 *
 *   - Volatile Holds: active `SnapshotView` handles (`snapRoots`) protecting
 *     logical reachability while open (dropped on crash).
 *   - Durable Holds: `PublishedManifest` `pinned_roots` + `delivery_roots`
 *     (`durPinned \cup durDelivery`), surviving crash + compaction.
 *   - Physical ReadGuards: `SlabPin` / `FrozenLeaf` borrowing bytes from
 *     visible slabs (preventing `unlink` until dropped).
 *   - Closed-index GC: `indexLive` atomically drops unreachable blocks so
 *     uncompacted slabs never expose zombie parents.
 *   - Durable Outbox (`outboxPending`): models pending cross-Frontier delivery
 *     dependencies; `BUG_VOLATILE_OUTBOX_PIN = TRUE` reproduces the exact
 *     crash + compaction replay failure when relying only on a volatile pin.
 *)

EXTENDS Integers, FiniteSets, TLC

DagChildren ==
    ("rootA" :> {"mid"} @@ "rootB" :> {"mid"} @@ "mid" :> {"leaf"} @@ "leaf" :> {})

CONSTANTS
    Blocks,     \* Abstract blocks
    Children,   \* DAG function [Blocks -> SUBSET Blocks]
    Slabs,      \* Physical slab IDs
    Snaps,      \* Volatile SnapshotView Hold IDs
    Guards,     \* Physical ReadGuard IDs
    MaxGen,     \* Generation bound
    BUG_IGNORE_READ_GUARDS,     \* FALSE in 0.5; TRUE reproduces use-after-unmap
    BUG_IGNORE_IDLE_SNAPSHOTS,  \* FALSE in 0.5; TRUE reproduces GC breaking idle snapshot
    BUG_VOLATILE_OUTBOX_PIN     \* FALSE in 0.5; TRUE reproduces crash+GC breaking durable outbox

SlabSym == Permutations(Slabs)
ValidRootSets == {{}, {"leaf"}, {"mid"}, {"rootA"}, {"rootB"}}

RECURSIVE ReachStep(_, _)
ReachStep(S, n) ==
    IF n = 0 THEN S
    ELSE ReachStep(S \cup UNION {Children[b] : b \in S}, n - 1)

Closure(roots) == ReachStep(roots, Cardinality(Blocks))

VARIABLES
    \* Physical slabs & closed logical index
    slabState,      \* [Slabs -> {"free", "active", "sealed", "retired", "unlinked"}]
    slabBlocks,     \* [Slabs -> SUBSET Blocks]
    slabDurable,    \* [Slabs -> BOOLEAN] whether slab bytes are fsynced on disk
    indexLive,      \* SUBSET Blocks logically visible (closed-index GC)

    \* Manifest generations (memory vs durable Synced watermark)
    memGen,         \* 0..MaxGen
    memPinned,      \* SUBSET Blocks (PublishedManifest::pinned_roots)
    memDelivery,    \* SUBSET Blocks (PublishedManifest::delivery_roots)
    durableGen,     \* 0..MaxGen
    durPinned,      \* SUBSET Blocks
    durDelivery,    \* SUBSET Blocks

    \* Durable outbox obligation owed to a downstream consumer until acknowledged
    outboxPending,  \* SUBSET Blocks

    \* In-flight WriteTransaction
    txState,        \* "idle" | "writing"
    txNewPinned,    \* SUBSET Blocks
    txNewDelivery,  \* SUBSET Blocks

    \* Volatile Holds (active SnapshotView handles)
    snapActive,     \* [Snaps -> BOOLEAN]
    snapRoots,      \* [Snaps -> SUBSET Blocks]

    \* Physical ReadGuards (`SlabPin` / `FrozenLeaf`)
    guardActive,    \* [Guards -> BOOLEAN]
    guardSlab,      \* [Guards -> Slabs \cup {0}]
    guardBlock      \* [Guards -> Blocks \cup {"NONE"}]

vars == <<
    slabState, slabBlocks, slabDurable, indexLive,
    memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
    outboxPending,
    txState, txNewPinned, txNewDelivery,
    snapActive, snapRoots,
    guardActive, guardSlab, guardBlock
>>

MappedSlabs   == {s \in Slabs : slabState[s] \in {"active", "sealed"}}
VisibleSlabs  == {s \in Slabs : slabState[s] \in {"active", "sealed", "retired"}}
MappedBlocks  == UNION {slabBlocks[s] : s \in MappedSlabs}
DurableBlocks == UNION {slabBlocks[s] : s \in {x \in MappedSlabs : slabDurable[x]}}

\* Unified provider-managed Hold set:
\*   durable manifest holds (pinned + delivery)
\*   \cup in-memory manifest holds (pinned + delivery)
\*   \cup active volatile SnapshotView holds.
HeldRoots ==
    memPinned \cup memDelivery
    \cup durPinned \cup durDelivery
    \cup (IF BUG_IGNORE_IDLE_SNAPSHOTS THEN {}
          ELSE UNION {snapRoots[sn] : sn \in {x \in Snaps : snapActive[x]}})

Init ==
    /\ slabState     = [s \in Slabs |-> "free"]
    /\ slabBlocks    = [s \in Slabs |-> {}]
    /\ slabDurable   = [s \in Slabs |-> FALSE]
    /\ indexLive     = {}
    /\ memGen        = 0
    /\ memPinned     = {}
    /\ memDelivery   = {}
    /\ durableGen    = 0
    /\ durPinned     = {}
    /\ durDelivery   = {}
    /\ outboxPending = {}
    /\ txState       = "idle"
    /\ txNewPinned   = {}
    /\ txNewDelivery = {}
    /\ snapActive    = [sn \in Snaps |-> FALSE]
    /\ snapRoots     = [sn \in Snaps |-> {}]
    /\ guardActive   = [g \in Guards |-> FALSE]
    /\ guardSlab     = [g \in Guards |-> 0]
    /\ guardBlock    = [g \in Guards |-> "NONE"]

\* 1. Begin a WriteTransaction choosing new `pinned_roots` (preserving pending delivery_roots).
BeginWriteTx(newPinned) ==
    /\ txState = "idle"
    /\ memGen < MaxGen
    /\ newPinned \in ValidRootSets
    /\ txState'       = "writing"
    /\ txNewPinned'   = newPinned
    /\ txNewDelivery' = memDelivery
    /\ UNCHANGED <<slabState, slabBlocks, slabDurable, indexLive,
                   memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
                   outboxPending, snapActive, snapRoots,
                   guardActive, guardSlab, guardBlock>>

\* 2. Stage a missing block needed by the transaction into an active slab.
StageBlock(b, s) ==
    /\ txState = "writing"
    /\ b \in Closure(txNewPinned \cup txNewDelivery)
    /\ b \notin indexLive
    /\ slabState[s] \in {"free", "active"}
    /\ slabState'  = [slabState  EXCEPT ![s] = "active"]
    /\ slabBlocks' = [slabBlocks EXCEPT ![s] = @ \cup {b}]
    /\ indexLive'  = indexLive \cup {b}
    /\ UNCHANGED <<slabDurable, memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
                   outboxPending, txState, txNewPinned, txNewDelivery,
                   snapActive, snapRoots, guardActive, guardSlab, guardBlock>>

\* 3. Seal an active slab (`0444` `PROT_READ`).
SealActiveSlab(s) ==
    /\ slabState[s] = "active"
    /\ txState = "idle"
    /\ slabState' = [slabState EXCEPT ![s] = "sealed"]
    /\ UNCHANGED <<slabBlocks, slabDurable, indexLive,
                   memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
                   outboxPending, txState, txNewPinned, txNewDelivery,
                   snapActive, snapRoots, guardActive, guardSlab, guardBlock>>

\* 4. Commit WriteTransaction in Buffered mode (atomic in RAM; durable watermark unchanged).
CommitBuffered ==
    /\ txState = "writing"
    /\ Closure(txNewPinned \cup txNewDelivery) \subseteq indexLive
    /\ memGen'      = memGen + 1
    /\ memPinned'   = txNewPinned
    /\ memDelivery' = txNewDelivery
    /\ txState'     = "idle"
    /\ txNewPinned' = {}
    /\ txNewDelivery' = {}
    /\ UNCHANGED <<slabState, slabBlocks, slabDurable, indexLive,
                   durableGen, durPinned, durDelivery, outboxPending,
                   snapActive, snapRoots, guardActive, guardSlab, guardBlock>>

\* 5. Commit WriteTransaction in Synced mode (fsyncs mapped slabs + durable manifest).
CommitSynced ==
    /\ txState = "writing"
    /\ Closure(txNewPinned \cup txNewDelivery) \subseteq indexLive
    /\ slabDurable' = [s \in Slabs |-> IF s \in MappedSlabs THEN TRUE ELSE slabDurable[s]]
    /\ memGen'      = memGen + 1
    /\ memPinned'   = txNewPinned
    /\ memDelivery' = txNewDelivery
    /\ durableGen'  = memGen + 1
    /\ durPinned'   = txNewPinned
    /\ durDelivery' = txNewDelivery
    /\ txState'     = "idle"
    /\ txNewPinned' = {}
    /\ txNewDelivery' = {}
    /\ UNCHANGED <<slabState, slabBlocks, indexLive, outboxPending,
                   snapActive, snapRoots, guardActive, guardSlab, guardBlock>>

\* 6. Enqueue a durable outbox delivery for a currently durable root `r \in durPinned`.
\*    - In 0.5 (`BUG_VOLATILE_OUTBOX_PIN = FALSE`): anchors `r` in durable `delivery_roots`.
\*    - With `BUG_VOLATILE_OUTBOX_PIN = TRUE`: relies ONLY on a volatile `SnapshotView` Hold!
EnqueueDelivery(r, sn) ==
    /\ txState = "idle"
    /\ r \in durPinned
    /\ r \notin outboxPending
    /\ outboxPending' = outboxPending \cup {r}
    /\ IF BUG_VOLATILE_OUTBOX_PIN THEN
           /\ ~snapActive[sn]
           /\ snapActive'  = [snapActive EXCEPT ![sn] = TRUE]
           /\ snapRoots'   = [snapRoots  EXCEPT ![sn] = {r}]
           /\ UNCHANGED <<memDelivery, durDelivery>>
       ELSE
           /\ memDelivery' = memDelivery \cup {r}
           /\ durDelivery' = durDelivery \cup {r}
           /\ UNCHANGED <<snapActive, snapRoots>>
    /\ UNCHANGED <<slabState, slabBlocks, slabDurable, indexLive,
                   memGen, memPinned, durableGen, durPinned,
                   txState, txNewPinned, txNewDelivery,
                   guardActive, guardSlab, guardBlock>>

\* 7. Acknowledge a durable outbox delivery, releasing its durable `delivery_roots` Hold.
AckDelivery(r) ==
    /\ txState = "idle"
    /\ r \in outboxPending
    /\ outboxPending' = outboxPending \ {r}
    /\ memDelivery'   = memDelivery \ {r}
    /\ durDelivery'   = durDelivery \ {r}
    /\ UNCHANGED <<slabState, slabBlocks, slabDurable, indexLive,
                   memGen, memPinned, durableGen, durPinned,
                   txState, txNewPinned, txNewDelivery,
                   snapActive, snapRoots, guardActive, guardSlab, guardBlock>>

\* 8. Open / Drop a volatile SnapshotView Hold (protects `memPinned \cup memDelivery`).
OpenSnapshot(sn) ==
    /\ ~snapActive[sn]
    /\ snapActive' = [snapActive EXCEPT ![sn] = TRUE]
    /\ snapRoots'  = [snapRoots  EXCEPT ![sn] = memPinned \cup memDelivery]
    /\ UNCHANGED <<slabState, slabBlocks, slabDurable, indexLive,
                   memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
                   outboxPending, txState, txNewPinned, txNewDelivery,
                   guardActive, guardSlab, guardBlock>>

DropSnapshot(sn) ==
    /\ snapActive[sn]
    /\ snapActive' = [snapActive EXCEPT ![sn] = FALSE]
    /\ snapRoots'  = [snapRoots  EXCEPT ![sn] = {}]
    /\ UNCHANGED <<slabState, slabBlocks, slabDurable, indexLive,
                   memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
                   outboxPending, txState, txNewPinned, txNewDelivery,
                   guardActive, guardSlab, guardBlock>>

\* 9. Acquire / Release physical ReadGuard on a mapped slab.
AcquireReadGuard(g, s, b) ==
    /\ ~guardActive[g]
    /\ s \in MappedSlabs
    /\ b \in (slabBlocks[s] \cap indexLive)
    /\ guardActive' = [guardActive EXCEPT ![g] = TRUE]
    /\ guardSlab'   = [guardSlab   EXCEPT ![g] = s]
    /\ guardBlock'  = [guardBlock  EXCEPT ![g] = b]
    /\ UNCHANGED <<slabState, slabBlocks, slabDurable, indexLive,
                   memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
                   outboxPending, txState, txNewPinned, txNewDelivery,
                   snapActive, snapRoots>>

ReleaseReadGuard(g) ==
    /\ guardActive[g]
    /\ guardActive' = [guardActive EXCEPT ![g] = FALSE]
    /\ guardSlab'   = [guardSlab   EXCEPT ![g] = 0]
    /\ guardBlock'  = [guardBlock  EXCEPT ![g] = "NONE"]
    /\ UNCHANGED <<slabState, slabBlocks, slabDurable, indexLive,
                   memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
                   outboxPending, txState, txNewPinned, txNewDelivery,
                   snapActive, snapRoots>>

\* 10. Online Closed-Index GC + Slab Compaction:
\*     Drops all unreachable blocks from `indexLive` atomically (zero zombies),
\*     copies live blocks out of `victim` into durable sealed `target`, and moves
\*     `victim` to `"retired"` (waiting for ReadGuards before `unlink`).
CompactCopyAndSwap(victim, target) ==
    /\ txState = "idle"
    /\ slabState[victim] = "sealed"
    /\ slabState[target] = "free"
    /\ victim # target
    /\ LET reachable      == Closure(HeldRoots)
           liveFromVictim == slabBlocks[victim] \cap reachable
       IN
       /\ indexLive' = indexLive \cap reachable
       /\ IF liveFromVictim = {} THEN
              /\ slabState' = [slabState EXCEPT ![victim] = "retired"]
              /\ UNCHANGED <<slabBlocks, slabDurable>>
          ELSE
              /\ slabState'   = [slabState   EXCEPT ![target] = "sealed", ![victim] = "retired"]
              /\ slabBlocks'  = [slabBlocks  EXCEPT ![target] = liveFromVictim]
              /\ slabDurable' = [slabDurable EXCEPT ![target] = TRUE]
    /\ UNCHANGED <<memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
                   outboxPending, txState, txNewPinned, txNewDelivery,
                   snapActive, snapRoots, guardActive, guardSlab, guardBlock>>

\* 11. Physically unlink a retired slab once every active ReadGuard on it has dropped.
UnlinkRetiredSlab(s) ==
    /\ slabState[s] = "retired"
    /\ (BUG_IGNORE_READ_GUARDS \/ \A g \in Guards : ~(guardActive[g] /\ guardSlab[g] = s))
    /\ slabState'   = [slabState   EXCEPT ![s] = "unlinked"]
    /\ slabBlocks'  = [slabBlocks  EXCEPT ![s] = {}]
    /\ slabDurable' = [slabDurable EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<indexLive, memGen, memPinned, memDelivery, durableGen, durPinned, durDelivery,
                   outboxPending, txState, txNewPinned, txNewDelivery,
                   snapActive, snapRoots, guardActive, guardSlab, guardBlock>>

\* 12. Crash & Recover at ANY step: wipes volatile state, un-synced slabs,
\*     open tx, volatile SnapshotView holds, and ReadGuards; recovers strictly
\*     the durable Synced manifest (including durable `durDelivery`!) and
\*     closed-index `Closure(durPinned \cup durDelivery)`.
CrashAndRecover ==
    /\ slabState' = [s \in Slabs |->
                        IF slabState[s] \in {"active", "sealed"} /\ slabDurable[s]
                        THEN "sealed"
                        ELSE "free"]
    /\ slabBlocks' = [s \in Slabs |->
                        IF slabState[s] \in {"active", "sealed"} /\ slabDurable[s]
                        THEN slabBlocks[s]
                        ELSE {}]
    /\ slabDurable' = [s \in Slabs |->
                        slabState[s] \in {"active", "sealed"} /\ slabDurable[s]]
    /\ indexLive'   = DurableBlocks \cap Closure(durPinned \cup durDelivery)
    /\ memGen'      = durableGen
    /\ memPinned'   = durPinned
    /\ memDelivery' = durDelivery
    /\ txState'     = "idle"
    /\ txNewPinned' = {}
    /\ txNewDelivery' = {}
    /\ snapActive'  = [sn \in Snaps |-> FALSE]
    /\ snapRoots'   = [sn \in Snaps |-> {}]
    /\ guardActive' = [g \in Guards |-> FALSE]
    /\ guardSlab'   = [g \in Guards |-> 0]
    /\ guardBlock'  = [g \in Guards |-> "NONE"]
    /\ UNCHANGED <<durableGen, durPinned, durDelivery, outboxPending>>

Next ==
    \/ \E r \in ValidRootSets : BeginWriteTx(r)
    \/ \E b \in Blocks, s \in Slabs : StageBlock(b, s)
    \/ \E s \in Slabs : SealActiveSlab(s) \/ UnlinkRetiredSlab(s)
    \/ CommitBuffered \/ CommitSynced
    \/ \E r \in Blocks, sn \in Snaps : EnqueueDelivery(r, sn)
    \/ \E r \in Blocks : AckDelivery(r)
    \/ \E sn \in Snaps : OpenSnapshot(sn) \/ DropSnapshot(sn)
    \/ \E g \in Guards, s \in Slabs, b \in Blocks : AcquireReadGuard(g, s, b)
    \/ \E g \in Guards : ReleaseReadGuard(g)
    \/ \E v, t \in Slabs : CompactCopyAndSwap(v, t)
    \/ CrashAndRecover

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

\* 1. Zero use-after-unmap for active physical ReadGuards.
NoUseAfterUnmap ==
    \A g \in Guards :
        guardActive[g] =>
            /\ guardSlab[g] \in VisibleSlabs
            /\ guardBlock[g] \in slabBlocks[guardSlab[g]]

\* 2. Volatile SnapshotView Hold reachability.
SnapshotReachability ==
    \A sn \in Snaps :
        snapActive[sn] => (Closure(snapRoots[sn]) \subseteq indexLive)

\* 3. Atomic crash recovery + closed-index invariant (`indexLive \subseteq MappedBlocks`).
AtomicCrashRecovery ==
    /\ indexLive \subseteq MappedBlocks
    /\ durableGen <= memGen
    /\ Closure(memPinned \cup memDelivery) \subseteq indexLive
    /\ Closure(durPinned \cup durDelivery) \subseteq DurableBlocks

\* 4. Durable outbox reachability: every unacknowledged delivery survives crash
\*    and compaction until explicitly acknowledged.
DurableOutboxReachability ==
    Closure(outboxPending) \subseteq (indexLive \cap DurableBlocks)

=============================================================================
