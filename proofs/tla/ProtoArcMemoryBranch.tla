----------------------- MODULE ProtoArcMemoryBranch -----------------------
(*
 * Formal TLA+ state machine for ProtoArc 0.7.1+ structurally shared
 * `MemProvider` (`PersistentMap` block + edge indexes, `MemSnapshot::fork_blocks`)
 * and Qune `ProtoArcFold<MemProvider>::branch_head`:
 *
 *   - `MemSnapshot` captures `PersistentMap` block and explicit-edge roots in
 *     O(1) without walking the index.
 *   - `fork_blocks()` starts an independent child `MemProvider` whose initial
 *     `state` AND `synced` crash-recovery baseline equal the captured snapshot
 *     (even when the parent had unsynced `SyncMode::Buffered` blocks!).
 *   - `branch_head()` commits the child's initial Frontier manifest in
 *     `SyncMode::Synced` (so `simulate_crash_reopen` before the child's first
 *     explicit `sync()` recovers `head_seq = 1` rather than an empty Frontier)
 *     while inheriting `sync_on_commit` for subsequent writes.
 *   - Independent per-provider `ReclaimUnreachable` GC and `CrashAndRecover`
 *     preserve sibling/parent/child DAG closures across both self-describing
 *     blocks (`SelfChildren`) and explicit edges (`BorrowedBlock::with_children`).
 *)

EXTENDS Integers, FiniteSets, TLC

\* "root" depends on "mid" via self-describing PA3* bytes (`SelfChildren`),
\* while "mid" depends on "leaf" via explicit `BorrowedBlock::with_children`
\* (modeling opaque blocks or custom layout edges).
SelfDag ==
    ("root" :> {"mid"} @@ "mid" :> {} @@ "leaf" :> {} @@ "bParent" :> {} @@ "bChild" :> {})
ExplicitDag ==
    ("root" :> {} @@ "mid" :> {"leaf"} @@ "leaf" :> {} @@ "bParent" :> {} @@ "bChild" :> {})

CONSTANTS
    Blocks,         \* {"root", "mid", "leaf", "bParent", "bChild"}
    SelfChildren,   \* [Blocks -> SUBSET Blocks] self-describing children
    ExplicitEdges,  \* [Blocks -> SUBSET Blocks] explicit edges passed on write
    Snaps,          \* {"s1"}
    BUG_EMPTY_FORK_SYNCED,        \* FALSE; TRUE sets child.synced = {} on fork_blocks()
    BUG_BUFFERED_BRANCH_MANIFEST, \* FALSE; TRUE commits child's initial branch manifest Buffered
    BUG_OMIT_EXPLICIT_EDGES       \* FALSE; TRUE drops explicit edges on fork / GC

Providers == {"parent", "child"}
EmptyEdgeMap == [b \in Blocks |-> {}]

RECURSIVE ReachStep(_, _, _)
ReachStep(S, edgeMap, n) ==
    IF n = 0 THEN S
    ELSE ReachStep(
             S \cup UNION {(SelfChildren[b] \cup edgeMap[b]) : b \in S},
             edgeMap,
             n - 1)

ClosureWith(roots, edgeMap) == ReachStep(roots, edgeMap, Cardinality(Blocks))

VARIABLES
    alive,          \* [Providers -> BOOLEAN]
    stateBlocks,    \* [Providers -> SUBSET Blocks]
    stateEdges,     \* [Providers -> [Blocks -> SUBSET Blocks]]
    statePinned,    \* [Providers -> SUBSET Blocks]
    syncBlocks,     \* [Providers -> SUBSET Blocks]
    syncEdges,      \* [Providers -> [Blocks -> SUBSET Blocks]]
    syncPinned,     \* [Providers -> SUBSET Blocks]
    branchBasis,    \* SUBSET Blocks: initial roots committed by `branch_head` on "child"
    snapOpen,       \* [Snaps -> BOOLEAN]
    snapOwner,      \* [Snaps -> Providers]
    snapBlocks,     \* [Snaps -> SUBSET Blocks]
    snapEdges,      \* [Snaps -> [Blocks -> SUBSET Blocks]]
    snapPinned      \* [Snaps -> SUBSET Blocks]

vars == <<
    alive, stateBlocks, stateEdges, statePinned,
    syncBlocks, syncEdges, syncPinned, branchBasis,
    snapOpen, snapOwner, snapBlocks, snapEdges, snapPinned
>>

Init ==
    /\ alive       = ("parent" :> TRUE @@ "child" :> FALSE)
    /\ stateBlocks = [p \in Providers |-> {}]
    /\ stateEdges  = [p \in Providers |-> EmptyEdgeMap]
    /\ statePinned = [p \in Providers |-> {}]
    /\ syncBlocks  = [p \in Providers |-> {}]
    /\ syncEdges   = [p \in Providers |-> EmptyEdgeMap]
    /\ syncPinned  = [p \in Providers |-> {}]
    /\ branchBasis = {}
    /\ snapOpen    = [sn \in Snaps |-> FALSE]
    /\ snapOwner   = [sn \in Snaps |-> "parent"]
    /\ snapBlocks  = [sn \in Snaps |-> {}]
    /\ snapEdges   = [sn \in Snaps |-> EmptyEdgeMap]
    /\ snapPinned  = [sn \in Snaps |-> {}]

\* 1a. Admit initial 3-block DAG ("root" -> "mid" -[explicit]-> "leaf") on parent
\*     in either `Buffered` or `Synced` mode.
AdmitInitialDag(isSynced) ==
    /\ alive["parent"]
    /\ stateBlocks["parent"] = {}
    /\ LET bs == {"root", "mid", "leaf"}
           es == IF BUG_OMIT_EXPLICIT_EDGES THEN EmptyEdgeMap
                 ELSE [b \in Blocks |-> IF b \in bs THEN ExplicitEdges[b] ELSE {}]
           ps == {"root"}
       IN
       /\ stateBlocks' = [stateBlocks EXCEPT !["parent"] = bs]
       /\ stateEdges'  = [stateEdges  EXCEPT !["parent"] = es]
       /\ statePinned' = [statePinned EXCEPT !["parent"] = ps]
       /\ IF isSynced THEN
              /\ syncBlocks' = [syncBlocks EXCEPT !["parent"] = bs]
              /\ syncEdges'  = [syncEdges  EXCEPT !["parent"] = es]
              /\ syncPinned' = [syncPinned EXCEPT !["parent"] = ps]
          ELSE
              UNCHANGED <<syncBlocks, syncEdges, syncPinned>>
    /\ UNCHANGED <<alive, branchBasis, snapOpen, snapOwner, snapBlocks, snapEdges, snapPinned>>

\* 1b. Independent post-branch write on parent ("bParent") or child ("bChild"),
\*     optionally superseding prior manifest roots (testing GC of shared ancestors!).
WriteLocal(p, b, keepPriorPins, isSynced) ==
    /\ alive["parent"] /\ alive["child"]
    /\ (p = "parent" => b = "bParent")
    /\ (p = "child"  => b = "bChild")
    /\ stateBlocks[p] # {}
    /\ LET nextB == stateBlocks[p] \cup {b}
           nextP == IF keepPriorPins THEN (statePinned[p] \cup {b}) ELSE {b}
       IN
       /\ stateBlocks' = [stateBlocks EXCEPT ![p] = nextB]
       /\ statePinned' = [statePinned EXCEPT ![p] = nextP]
       /\ IF isSynced THEN
              /\ syncBlocks' = [syncBlocks EXCEPT ![p] = nextB]
              /\ syncEdges'  = [syncEdges  EXCEPT ![p] = stateEdges[p]]
              /\ syncPinned' = [syncPinned EXCEPT ![p] = nextP]
              /\ (IF p = "child" THEN branchBasis' = nextP ELSE UNCHANGED branchBasis)
          ELSE
              UNCHANGED <<syncBlocks, syncEdges, syncPinned, branchBasis>>
    /\ UNCHANGED <<alive, stateEdges, snapOpen, snapOwner, snapBlocks, snapEdges, snapPinned>>

\* 2. Explicit `provider.sync()` on `p`.
FlushSync(p) ==
    /\ alive[p]
    /\ syncBlocks' = [syncBlocks EXCEPT ![p] = stateBlocks[p]]
    /\ syncEdges'  = [syncEdges  EXCEPT ![p] = stateEdges[p]]
    /\ syncPinned' = [syncPinned EXCEPT ![p] = statePinned[p]]
    /\ (IF p = "child" THEN branchBasis' = statePinned[p] ELSE UNCHANGED branchBasis)
    /\ UNCHANGED <<alive, stateBlocks, stateEdges, statePinned,
                   snapOpen, snapOwner, snapBlocks, snapEdges, snapPinned>>

\* 3. Open / Drop a point-in-time `MemSnapshot` sharing `PersistentMap` roots in O(1).
OpenSnapshot(p, sn) ==
    /\ alive[p]
    /\ ~snapOpen[sn]
    /\ snapOpen'   = [snapOpen   EXCEPT ![sn] = TRUE]
    /\ snapOwner'  = [snapOwner  EXCEPT ![sn] = p]
    /\ snapBlocks' = [snapBlocks EXCEPT ![sn] = stateBlocks[p]]
    /\ snapEdges'  = [snapEdges  EXCEPT ![sn] = stateEdges[p]]
    /\ snapPinned' = [snapPinned EXCEPT ![sn] = statePinned[p]]
    /\ UNCHANGED <<alive, stateBlocks, stateEdges, statePinned,
                   syncBlocks, syncEdges, syncPinned, branchBasis>>

DropSnapshot(sn) ==
    /\ snapOpen[sn]
    /\ snapOpen'   = [snapOpen   EXCEPT ![sn] = FALSE]
    /\ snapBlocks' = [snapBlocks EXCEPT ![sn] = {}]
    /\ snapEdges'  = [snapEdges  EXCEPT ![sn] = EmptyEdgeMap]
    /\ snapPinned' = [snapPinned EXCEPT ![sn] = {}]
    /\ UNCHANGED <<alive, stateBlocks, stateEdges, statePinned,
                   syncBlocks, syncEdges, syncPinned, branchBasis, snapOwner>>

\* 4. `MemSnapshot::fork_blocks()` + `ProtoArcFold::branch_head`:
\*    Spawns "child" from parent snapshot `sn` with independent manifest & GC.
BranchHeadFromSnapshot(sn) ==
    /\ snapOpen[sn]
    /\ snapOwner[sn] = "parent"
    /\ ~alive["child"]
    /\ snapPinned[sn] # {}
    /\ LET basisB == snapBlocks[sn]
           basisE == snapEdges[sn]
           basisP == snapPinned[sn]
           initSyncB == IF BUG_EMPTY_FORK_SYNCED THEN {} ELSE basisB
           initSyncE == IF BUG_EMPTY_FORK_SYNCED THEN EmptyEdgeMap ELSE basisE
           initSyncP == IF BUG_BUFFERED_BRANCH_MANIFEST THEN {} ELSE basisP
       IN
       /\ alive'       = [alive       EXCEPT !["child"] = TRUE]
       /\ stateBlocks' = [stateBlocks EXCEPT !["child"] = basisB]
       /\ stateEdges'  = [stateEdges  EXCEPT !["child"] = basisE]
       /\ statePinned' = [statePinned EXCEPT !["child"] = basisP]
       /\ syncBlocks'  = [syncBlocks  EXCEPT !["child"] = initSyncB]
       /\ syncEdges'   = [syncEdges   EXCEPT !["child"] = initSyncE]
       /\ syncPinned'  = [syncPinned  EXCEPT !["child"] = initSyncP]
       /\ branchBasis' = basisP
    /\ UNCHANGED <<snapOpen, snapOwner, snapBlocks, snapEdges, snapPinned>>

\* 5. Independent closed-index `reclaim_unreachable` on provider `p`:
\*    Reclaims unreachable blocks on `p` without perturbing the other provider's
\*    `PersistentMap` roots or open snapshots!
ReclaimUnreachable(p) ==
    /\ alive[p]
    /\ LET heldSnaps == {sn \in Snaps : snapOpen[sn] /\ snapOwner[sn] = p}
           roots     == statePinned[p] \cup UNION {snapPinned[sn] : sn \in heldSnaps}
           reach     == ClosureWith(roots, stateEdges[p])
           keptB     == stateBlocks[p] \cap reach
           keptE     == [b \in Blocks |-> IF b \in keptB THEN stateEdges[p][b] ELSE {}]
       IN
       /\ stateBlocks' = [stateBlocks EXCEPT ![p] = keptB]
       /\ stateEdges'  = [stateEdges  EXCEPT ![p] = keptE]
       /\ syncBlocks'  = [syncBlocks  EXCEPT ![p] = keptB]
       /\ syncEdges'   = [syncEdges   EXCEPT ![p] = keptE]
       /\ syncPinned'  = [syncPinned  EXCEPT ![p] = statePinned[p]]
       /\ (IF p = "child" THEN branchBasis' = statePinned[p] ELSE UNCHANGED branchBasis)
    /\ UNCHANGED <<alive, statePinned, snapOpen, snapOwner, snapBlocks, snapEdges, snapPinned>>

\* 6. Simulated crash & reopen on provider `p` (`simulate_crash_reopen`):
\*    Rolls `p` back to `sync*[p]` and drops volatile snapshots owned by `p`.
CrashAndRecover(p) ==
    /\ alive[p]
    /\ stateBlocks' = [stateBlocks EXCEPT ![p] = syncBlocks[p]]
    /\ stateEdges'  = [stateEdges  EXCEPT ![p] = syncEdges[p]]
    /\ statePinned' = [statePinned EXCEPT ![p] = syncPinned[p]]
    /\ snapOpen'    = [sn \in Snaps |-> IF snapOwner[sn] = p THEN FALSE ELSE snapOpen[sn]]
    /\ snapBlocks'  = [sn \in Snaps |-> IF snapOwner[sn] = p THEN {} ELSE snapBlocks[sn]]
    /\ snapEdges'   = [sn \in Snaps |-> IF snapOwner[sn] = p THEN EmptyEdgeMap ELSE snapEdges[sn]]
    /\ snapPinned'  = [sn \in Snaps |-> IF snapOwner[sn] = p THEN {} ELSE snapPinned[sn]]
    /\ UNCHANGED <<alive, syncBlocks, syncEdges, syncPinned, branchBasis, snapOwner>>

Next ==
    \/ \E s \in BOOLEAN : AdmitInitialDag(s)
    \/ \E p \in Providers, keep \in BOOLEAN, s \in BOOLEAN :
           WriteLocal(p, IF p = "parent" THEN "bParent" ELSE "bChild", keep, s)
    \/ \E p \in Providers : FlushSync(p) \/ ReclaimUnreachable(p) \/ CrashAndRecover(p)
    \/ \E p \in Providers, sn \in Snaps : OpenSnapshot(p, sn)
    \/ \E sn \in Snaps : DropSnapshot(sn) \/ BranchHeadFromSnapshot(sn)

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

\* True full DAG closure (including explicit edges that must never be lost!).
TrueClosure(roots) ==
    ClosureWith(roots, ExplicitEdges)

\* 1. Every live provider's active and synced manifests retain their complete true DAG
\*    closure (including explicit-edge children!), completely isolated from sibling GC,
\*    sibling writes, or parent crash rollback.
BranchIsolationAndClosure ==
    /\ \A p \in Providers :
           alive[p] =>
               /\ TrueClosure(statePinned[p]) \subseteq stateBlocks[p]
               /\ TrueClosure(syncPinned[p])  \subseteq syncBlocks[p]
    /\ (alive["parent"] /\ alive["child"]) =>
           /\ "bChild"  \notin stateBlocks["parent"]
           /\ "bParent" \notin stateBlocks["child"]

\* 2. A branched child Frontier always recovers its committed head Cut (`branchBasis`)
\*    across `simulate_crash_reopen`, even before its first post-branch `sync()` and even
\*    if its parent admitted the basis under `SyncMode::Buffered` and later crashed!
ChildInitialCutCrashSafe ==
    alive["child"] =>
        /\ syncPinned["child"] = branchBasis
        /\ TrueClosure(branchBasis) \subseteq syncBlocks["child"]

\* 3. Every open `MemSnapshot` retains its complete DAG closure across concurrent writes/GC.
SnapshotIsolation ==
    \A sn \in Snaps :
        snapOpen[sn] => (TrueClosure(snapPinned[sn]) \subseteq snapBlocks[sn])

=============================================================================
