-------------------------- MODULE ProtoArcCasArena --------------------------
(*
 * Simplified formal TLA+ state machine for ProtoArc 0.5 `CasArena`, unified
 * `Hold` retention, single `slotRefs` refcount, fail-closed `try_retain`
 * (including Cold-child verification), generation-qualified `SlotId`, strict
 * non-escaping `EpochScope`, concurrent `Promote` & `Discard`, and concurrent
 * persistent-base reclamation.
 *
 * Simplifications over Rev 3:
 *   1. Single `slotRefs` counter (unifying fork holds, promotion holds, and
 *      parent-slot holds) with iterative cascade on `slotRefs == 0`.
 *   2. Atomic bottom-up slot installation removes the redundant `slotPublished`
 *      variable: `s \in LiveSlots` iff `s` is installed and all children pinned.
 *   3. Unified `baseHold[f]` representing each fork's downward-closed
 *      `SnapshotPin` Hold over `Closure(basePubRoots)`.
 *
 * Setting `BUG_SKIP_COLD_CHILD_CHECK`, `BUG_UNPINNED_BASE_CONTAINS`, or
 * `BUG_ZOMBIE_BASE_PIN` to TRUE reproduces the three missing-block failure
 * modes closed by ProtoArc 0.5.
 *)

EXTENDS Integers, FiniteSets, Sequences, TLC

\* 4-block shared-subtree DAG:
\*   rootA -> mid -> leaf
\*   rootB -> mid -> leaf
DagChildren ==
    ("rootA" :> {"mid"} @@ "rootB" :> {"mid"} @@ "mid" :> {"leaf"} @@ "leaf" :> {})

\* Compact 3-block shared-subtree DAG (rootA -> leaf, rootB -> leaf) for fast
\* 100%-exhaustive CI model checking.
DagChildren3 ==
    ("rootA" :> {"leaf"} @@ "rootB" :> {"leaf"} @@ "leaf" :> {})

CONSTANTS
    Blocks,         \* Finite set of abstract content-addressed block hashes
    Children,       \* Function [Blocks -> SUBSET Blocks] forming an acyclic DAG
    Slots,          \* Finite set of arena slot indices
    Forks,          \* Finite set of ForkHandle IDs
    Promos,         \* Finite set of concurrent PromotionPin Hold IDs
    Epochs,         \* Finite set of EpochScope IDs; 0 = general arena
    MaxGen,         \* Bound on slot generation counter for finite state space
    BUG_SKIP_COLD_CHILD_CHECK,  \* FALSE in 0.5; TRUE reproduces Cold-child bug
    BUG_UNPINNED_BASE_CONTAINS, \* FALSE in 0.5; TRUE reproduces base-GC race
    BUG_ZOMBIE_BASE_PIN         \* FALSE in 0.5; TRUE reproduces zombie-slab-block bug

ArenaSym == Permutations(Slots) \cup Permutations(Forks)

ASSUME
    /\ 0 \notin Epochs
    /\ \A b \in Blocks : Children[b] \subseteq Blocks

\* Transitive closure of DAG reachability from a set of root blocks.
RECURSIVE ReachStep(_, _)
ReachStep(S, n) ==
    IF n = 0 THEN S
    ELSE ReachStep(S \cup UNION {Children[b] : b \in S}, n - 1)

Closure(roots) == ReachStep(roots, Cardinality(Blocks))

VARIABLES
    \* Persistent base store & per-fork SnapshotPin Holds
    baseBlocks,     \* SUBSET Blocks physically present in persistent base store
    basePubRoots,   \* SUBSET Blocks published as durable roots in base store
    baseHold,       \* [Forks -> SUBSET Blocks] active SnapshotPin Hold per fork

    \* CasArena slot table (single unified `slotRefs` + generation-safe `slotGen`)
    slotBlock,      \* [Slots -> Blocks \cup {"NONE"}]
    slotGen,        \* [Slots -> 0..MaxGen]
    slotRefs,       \* [Slots -> Nat] unified count: fork holds + promo holds + parent holds
    slotChildren,   \* [Slots -> SUBSET Slots] direct ephemeral child slots
    slotEpoch,      \* [Slots -> {0} \cup Epochs] owning epoch (0 = general arena)

    \* Fork handles (Idle -> Live <-> Dehydrating)
    forkState,      \* [Forks -> {"idle", "dehydrating", "live"}]
    forkEpoch,      \* [Forks -> {0} \cup Epochs]
    forkOwned,      \* [Forks -> SUBSET (Slots \X (0..MaxGen))] committed (slot, gen) holds
    forkStaged,     \* [Forks -> SUBSET (Slots \X (0..MaxGen))] tentative holds in current dehydrate
    forkTarget,     \* [Forks -> Blocks \cup {"NONE"}] root currently being dehydrated
    forkRoots,      \* [Forks -> SUBSET Blocks] live root blocks owned by this fork

    \* Concurrent PromotionPin Holds
    promoState,     \* [Promos -> {"idle", "pinned"}]
    promoHeld,      \* [Promos -> SUBSET (Slots \X (0..MaxGen))]
    promoRoots,     \* [Promos -> SUBSET Blocks]

    \* EpochScopes
    epochState      \* [Epochs -> {"idle", "open"}]

vars == <<
    baseBlocks, basePubRoots, baseHold,
    slotBlock, slotGen, slotRefs, slotChildren, slotEpoch,
    forkState, forkEpoch, forkOwned, forkStaged, forkTarget, forkRoots,
    promoState, promoHeld, promoRoots,
    epochState
>>

LiveSlots == {s \in Slots : slotBlock[s] # "NONE"}
LiveArenaBlocks == {slotBlock[s] : s \in LiveSlots}
SlotsOf(pairs) == {sg[1] : sg \in pairs}

\* Exact iterative cascade release on unified `slotRefs`:
\* Decrements initial holds `decMap`; whenever any live slot reaches `refs == 0`,
\* reclaims it and decrements `refs` on all its direct ephemeral children until
\* fixed point.
RECURSIVE CascadeStep(_, _, _)
CascadeStep(refs, dead, n) ==
    IF n = 0 THEN [refs |-> refs, dead |-> dead]
    ELSE
        LET newlyDead == {s \in (LiveSlots \ dead) : refs[s] = 0}
        IN IF newlyDead = {} THEN [refs |-> refs, dead |-> dead]
           ELSE
               LET allDead == dead \cup newlyDead
                   nextRefs == [x \in Slots |->
                       IF x \in allDead THEN 0
                       ELSE refs[x] - Cardinality({p \in newlyDead : x \in slotChildren[p]})]
               IN CascadeStep(nextRefs, allDead, n - 1)

ApplyRelease(decMap) ==
    LET initRefs == [s \in Slots |->
            IF s \in LiveSlots THEN slotRefs[s] - decMap[s] ELSE 0]
        res  == CascadeStep(initRefs, {}, Cardinality(Slots))
        dead == res.dead
    IN [
        dead     |-> dead,
        newBlock |-> [s \in Slots |-> IF s \in dead THEN "NONE" ELSE slotBlock[s]],
        newGen   |-> [s \in Slots |-> IF s \in dead /\ slotGen[s] < MaxGen
                                      THEN slotGen[s] + 1 ELSE slotGen[s]],
        newRefs  |-> res.refs,
        newKids  |-> [s \in Slots |-> IF s \in dead THEN {} ELSE slotChildren[s]],
        newEp    |-> [s \in Slots |-> IF s \in dead THEN 0 ELSE slotEpoch[s]]
    ]

\* Whether fork `f` has block `b` satisfied via its base SnapshotPin Hold or arena holds.
BlockSatisfiedForFork(f, b) ==
    \/ b \in baseHold[f]
    \/ (BUG_UNPINNED_BASE_CONTAINS /\ b \in baseBlocks)
    \/ \E sg \in (forkOwned[f] \cup forkStaged[f]) : slotBlock[sg[1]] = b

\* Representative initial base states including an uncompacted-slab zombie block
\* (`rootB` physically present while its child was already reclaimed).
InitPairs ==
    IF "mid" \in Blocks THEN {
        <<{}, {}>>,
        <<{"leaf"}, {"leaf"}>>,
        <<{"mid"}, {"mid", "leaf"}>>,
        <<{}, {"rootB", "leaf"}>>
    } ELSE {
        <<{}, {}>>,
        <<{"leaf"}, {"leaf"}>>,
        <<{}, {"rootB"}>>
    }

Init ==
    /\ \E pair \in InitPairs : basePubRoots = pair[1] /\ baseBlocks = pair[2]
    /\ baseHold     = [f \in Forks |-> {}]
    /\ slotBlock    = [s \in Slots |-> "NONE"]
    /\ slotGen      = [s \in Slots |-> 0]
    /\ slotRefs     = [s \in Slots |-> 0]
    /\ slotChildren = [s \in Slots |-> {}]
    /\ slotEpoch    = [s \in Slots |-> 0]
    /\ forkState    = [f \in Forks |-> "idle"]
    /\ forkEpoch    = [f \in Forks |-> 0]
    /\ forkOwned    = [f \in Forks |-> {}]
    /\ forkStaged   = [f \in Forks |-> {}]
    /\ forkTarget   = [f \in Forks |-> "NONE"]
    /\ forkRoots    = [f \in Forks |-> {}]
    /\ promoState   = [p \in Promos |-> "idle"]
    /\ promoHeld    = [p \in Promos |-> {}]
    /\ promoRoots   = [p \in Promos |-> {}]
    /\ epochState   = [e \in Epochs |-> "idle"]

\* ---------------------------------------------------------------------------
\* Actions
\* ---------------------------------------------------------------------------

OpenEpoch(e) ==
    /\ epochState[e] = "idle"
    /\ epochState' = [epochState EXCEPT ![e] = "open"]
    /\ UNCHANGED <<baseBlocks, basePubRoots, baseHold,
                   slotBlock, slotGen, slotRefs, slotChildren, slotEpoch,
                   forkState, forkEpoch, forkOwned, forkStaged, forkTarget, forkRoots,
                   promoState, promoHeld, promoRoots>>

\* Open a ForkHandle in general arena (e = 0) or open EpochScope (e \in Epochs),
\* acquiring a downward-closed SnapshotPin Hold on `Closure(basePubRoots)`.
OpenFork(f, e) ==
    /\ forkState[f] = "idle"
    /\ IF e = 0 THEN TRUE ELSE epochState[e] = "open"
    /\ forkState' = [forkState EXCEPT ![f] = "live"]
    /\ forkEpoch' = [forkEpoch EXCEPT ![f] = e]
    /\ baseHold'  = [baseHold  EXCEPT ![f] =
                        IF BUG_UNPINNED_BASE_CONTAINS THEN {}
                        ELSE IF BUG_ZOMBIE_BASE_PIN THEN baseBlocks
                        ELSE Closure(basePubRoots)]
    /\ UNCHANGED <<baseBlocks, basePubRoots,
                   slotBlock, slotGen, slotRefs, slotChildren, slotEpoch,
                   forkOwned, forkStaged, forkTarget, forkRoots,
                   promoState, promoHeld, promoRoots, epochState>>

BeginDehydrate(f, target) ==
    /\ forkState[f] = "live"
    /\ target \notin forkRoots[f]
    /\ forkState'  = [forkState  EXCEPT ![f] = "dehydrating"]
    /\ forkTarget' = [forkTarget EXCEPT ![f] = target]
    /\ forkStaged' = [forkStaged EXCEPT ![f] = {}]
    /\ UNCHANGED <<baseBlocks, basePubRoots, baseHold,
                   slotBlock, slotGen, slotRefs, slotChildren, slotEpoch,
                   forkEpoch, forkOwned, forkRoots,
                   promoState, promoHeld, promoRoots, epochState>>

\* Retain an already-installed live arena slot (`slotRefs[s] += 1`), respecting
\* strict EpochScope non-escape.
DehydrateTryRetain(f, b) ==
    /\ forkState[f] = "dehydrating"
    /\ b \in Closure({forkTarget[f]})
    /\ ~BlockSatisfiedForFork(f, b)
    /\ \E s \in LiveSlots :
        /\ slotBlock[s] = b
        /\ (slotEpoch[s] = 0 \/ slotEpoch[s] = forkEpoch[f])
        /\ slotRefs'   = [slotRefs   EXCEPT ![s] = @ + 1]
        /\ forkStaged' = [forkStaged EXCEPT ![f] = @ \cup {<<s, slotGen[s]>>}]
    /\ UNCHANGED <<baseBlocks, basePubRoots, baseHold,
                   slotBlock, slotGen, slotChildren, slotEpoch,
                   forkState, forkEpoch, forkOwned, forkTarget, forkRoots,
                   promoState, promoHeld, promoRoots, epochState>>

\* Atomic bottom-up slot installation: requires all children (including Cold
\* children) to be satisfied first, installs `s` with `slotRefs[s] = 1`, and
\* increments `slotRefs[c] += 1` for every direct ephemeral child slot `c`.
DehydrateInsert(f, b) ==
    /\ forkState[f] = "dehydrating"
    /\ b \in Closure({forkTarget[f]})
    /\ ~BlockSatisfiedForFork(f, b)
    /\ ~\E s \in LiveSlots :
           slotBlock[s] = b /\ (slotEpoch[s] = 0 \/ slotEpoch[s] = forkEpoch[f])
    /\ (BUG_SKIP_COLD_CHILD_CHECK \/ \A c \in Children[b] : BlockSatisfiedForFork(f, c))
    /\ \E s \in Slots :
        /\ slotBlock[s] = "NONE"
        /\ LET ephChildSlots ==
                   {sg[1] : sg \in {p \in (forkOwned[f] \cup forkStaged[f]) :
                       slotBlock[p[1]] \in Children[b] /\ slotBlock[p[1]] \notin baseHold[f]}}
           IN
           /\ slotBlock'    = [slotBlock    EXCEPT ![s] = b]
           /\ slotChildren' = [slotChildren EXCEPT ![s] = ephChildSlots]
           /\ slotRefs'     = [x \in Slots |->
                                  IF x = s THEN 1
                                  ELSE IF x \in ephChildSlots THEN slotRefs[x] + 1
                                  ELSE slotRefs[x]]
           /\ slotEpoch'    = [slotEpoch    EXCEPT ![s] = forkEpoch[f]]
           /\ forkStaged'   = [forkStaged   EXCEPT ![f] = @ \cup {<<s, slotGen[s]>>}]
    /\ UNCHANGED <<baseBlocks, basePubRoots, baseHold, slotGen,
                   forkState, forkEpoch, forkOwned, forkTarget, forkRoots,
                   promoState, promoHeld, promoRoots, epochState>>

CommitDehydrate(f) ==
    /\ forkState[f] = "dehydrating"
    /\ BlockSatisfiedForFork(f, forkTarget[f])
    /\ forkState'  = [forkState  EXCEPT ![f] = "live"]
    /\ forkOwned'  = [forkOwned  EXCEPT ![f] = @ \cup forkStaged[f]]
    /\ forkStaged' = [forkStaged EXCEPT ![f] = {}]
    /\ forkRoots'  = [forkRoots  EXCEPT ![f] = @ \cup {forkTarget[f]}]
    /\ forkTarget' = [forkTarget EXCEPT ![f] = "NONE"]
    /\ UNCHANGED <<baseBlocks, basePubRoots, baseHold,
                   slotBlock, slotGen, slotRefs, slotChildren, slotEpoch,
                   forkEpoch, promoState, promoHeld, promoRoots, epochState>>

AbortDehydrate(f) ==
    /\ forkState[f] = "dehydrating"
    /\ LET dec == [s \in Slots |-> IF s \in SlotsOf(forkStaged[f]) THEN 1 ELSE 0]
           res == ApplyRelease(dec)
       IN
       /\ slotBlock'    = res.newBlock
       /\ slotGen'      = res.newGen
       /\ slotRefs'     = res.newRefs
       /\ slotChildren' = res.newKids
       /\ slotEpoch'    = res.newEp
    /\ forkState'  = [forkState  EXCEPT ![f] = "live"]
    /\ forkStaged' = [forkStaged EXCEPT ![f] = {}]
    /\ forkTarget' = [forkTarget EXCEPT ![f] = "NONE"]
    /\ UNCHANGED <<baseBlocks, basePubRoots, baseHold, forkEpoch, forkOwned, forkRoots,
                   promoState, promoHeld, promoRoots, epochState>>

\* Acquire an independent PromotionPin Hold (`slotRefs += 1`).
PromoteBegin(p, f) ==
    /\ promoState[p] = "idle"
    /\ forkState[f] = "live"
    /\ forkRoots[f] # {}
    /\ promoState' = [promoState EXCEPT ![p] = "pinned"]
    /\ promoHeld'  = [promoHeld  EXCEPT ![p] = forkOwned[f]]
    /\ promoRoots' = [promoRoots EXCEPT ![p] = forkRoots[f]]
    /\ slotRefs'   = [s \in Slots |->
                         IF s \in SlotsOf(forkOwned[f]) THEN slotRefs[s] + 1
                         ELSE slotRefs[s]]
    /\ UNCHANGED <<baseBlocks, basePubRoots, baseHold,
                   slotBlock, slotGen, slotChildren, slotEpoch,
                   forkState, forkEpoch, forkOwned, forkStaged, forkTarget, forkRoots,
                   epochState>>

PromoteFinish(p) ==
    /\ promoState[p] = "pinned"
    /\ LET flushed == Closure(promoRoots[p]) \cap (baseBlocks \cup LiveArenaBlocks)
           dec     == [s \in Slots |-> IF s \in SlotsOf(promoHeld[p]) THEN 1 ELSE 0]
           res     == ApplyRelease(dec)
       IN
       /\ baseBlocks'   = baseBlocks \cup flushed
       /\ basePubRoots' = basePubRoots \cup promoRoots[p]
       /\ slotBlock'    = res.newBlock
       /\ slotGen'      = res.newGen
       /\ slotRefs'     = res.newRefs
       /\ slotChildren' = res.newKids
       /\ slotEpoch'    = res.newEp
    /\ promoState' = [promoState EXCEPT ![p] = "idle"]
    /\ promoHeld'  = [promoHeld  EXCEPT ![p] = {}]
    /\ promoRoots' = [promoRoots EXCEPT ![p] = {}]
    /\ UNCHANGED <<baseHold, forkState, forkEpoch, forkOwned, forkStaged, forkTarget, forkRoots,
                   epochState>>

PromoteFail(p) ==
    /\ promoState[p] = "pinned"
    /\ LET dec == [s \in Slots |-> IF s \in SlotsOf(promoHeld[p]) THEN 1 ELSE 0]
           res == ApplyRelease(dec)
       IN
       /\ slotBlock'    = res.newBlock
       /\ slotGen'      = res.newGen
       /\ slotRefs'     = res.newRefs
       /\ slotChildren' = res.newKids
       /\ slotEpoch'    = res.newEp
    /\ promoState' = [promoState EXCEPT ![p] = "idle"]
    /\ promoHeld'  = [promoHeld  EXCEPT ![p] = {}]
    /\ promoRoots' = [promoRoots EXCEPT ![p] = {}]
    /\ UNCHANGED <<baseBlocks, basePubRoots, baseHold,
                   forkState, forkEpoch, forkOwned, forkStaged, forkTarget, forkRoots,
                   epochState>>

DiscardFork(f) ==
    /\ forkState[f] = "live"
    /\ LET dec == [s \in Slots |-> IF s \in SlotsOf(forkOwned[f]) THEN 1 ELSE 0]
           res == ApplyRelease(dec)
       IN
       /\ slotBlock'    = res.newBlock
       /\ slotGen'      = res.newGen
       /\ slotRefs'     = res.newRefs
       /\ slotChildren' = res.newKids
       /\ slotEpoch'    = res.newEp
    /\ forkState' = [forkState EXCEPT ![f] = "idle"]
    /\ forkEpoch' = [forkEpoch EXCEPT ![f] = 0]
    /\ forkOwned' = [forkOwned EXCEPT ![f] = {}]
    /\ forkRoots' = [forkRoots EXCEPT ![f] = {}]
    /\ baseHold'  = [baseHold  EXCEPT ![f] = {}]
    /\ UNCHANGED <<baseBlocks, basePubRoots, forkStaged, forkTarget,
                   promoState, promoHeld, promoRoots, epochState>>

\* Bulk-drop an EpochScope in O(slabs), releasing epoch-e slots and cascading
\* any holds held on epoch-0 slots by epoch-e forks or epoch-e parent slots.
DropEpoch(e) ==
    /\ epochState[e] = "open"
    /\ ~\E f \in Forks : forkEpoch[f] = e /\ forkState[f] = "dehydrating"
    /\ ~\E p \in Promos : promoState[p] = "pinned" /\
                          \E sg \in promoHeld[p] : slotEpoch[sg[1]] = e
    /\ LET epForks == {f \in Forks : forkState[f] = "live" /\ forkEpoch[f] = e}
           epSlots == {s \in LiveSlots : slotEpoch[s] = e}
           dec == [s \in Slots |->
                      IF s \in epSlots THEN slotRefs[s]
                      ELSE Cardinality({f \in epForks : s \in SlotsOf(forkOwned[f])})]
           res == ApplyRelease(dec)
       IN
       /\ slotBlock'    = res.newBlock
       /\ slotGen'      = res.newGen
       /\ slotRefs'     = res.newRefs
       /\ slotChildren' = res.newKids
       /\ slotEpoch'    = res.newEp
       /\ forkState' = [f \in Forks |-> IF f \in epForks THEN "idle" ELSE forkState[f]]
       /\ forkEpoch' = [f \in Forks |-> IF f \in epForks THEN 0 ELSE forkEpoch[f]]
       /\ forkOwned' = [f \in Forks |-> IF f \in epForks THEN {} ELSE forkOwned[f]]
       /\ forkRoots' = [f \in Forks |-> IF f \in epForks THEN {} ELSE forkRoots[f]]
       /\ baseHold'  = [f \in Forks |-> IF f \in epForks THEN {} ELSE baseHold[f]]
    /\ epochState' = [epochState EXCEPT ![e] = "idle"]
    /\ UNCHANGED <<baseBlocks, basePubRoots, forkStaged, forkTarget,
                   promoState, promoHeld, promoRoots>>

\* Concurrent base-store reclamation of blocks held by neither durable roots nor baseHolds.
BaseReclaim(b) ==
    /\ b \in baseBlocks
    /\ b \notin Closure(basePubRoots)
    /\ \A f \in Forks : b \notin baseHold[f]
    /\ baseBlocks' = baseBlocks \ {b}
    /\ UNCHANGED <<basePubRoots, baseHold,
                   slotBlock, slotGen, slotRefs, slotChildren, slotEpoch,
                   forkState, forkEpoch, forkOwned, forkStaged, forkTarget, forkRoots,
                   promoState, promoHeld, promoRoots, epochState>>

Next ==
    \/ \E e \in Epochs : OpenEpoch(e) \/ DropEpoch(e)
    \/ \E f \in Forks, e \in ({0} \cup Epochs) : OpenFork(f, e)
    \/ \E f \in Forks, b \in Blocks : BeginDehydrate(f, b) \/ DehydrateTryRetain(f, b) \/ DehydrateInsert(f, b)
    \/ \E f \in Forks : CommitDehydrate(f) \/ AbortDehydrate(f) \/ DiscardFork(f)
    \/ \E p \in Promos, f \in Forks : PromoteBegin(p, f)
    \/ \E p \in Promos : PromoteFinish(p) \/ PromoteFail(p)
    \/ \E b \in Blocks : BaseReclaim(b)

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

\* 1. Unified single-counter exactness: `slotRefs[s]` equals the exact count of
\*    active fork holds + promotion holds + live parent-slot holds.
RefCountConsistent ==
    \A s \in Slots :
        /\ (s \in LiveSlots) =>
            /\ slotRefs[s] > 0
            /\ slotRefs[s] =
                   Cardinality({f \in Forks : s \in SlotsOf(forkOwned[f] \cup forkStaged[f])})
                   + Cardinality({p \in Promos : s \in SlotsOf(promoHeld[p])})
                   + Cardinality({parent \in LiveSlots : s \in slotChildren[parent]})
        /\ (s \notin LiveSlots) => (slotRefs[s] = 0 /\ slotChildren[s] = {})

\* 2. Generation-qualified SlotIds prevent stale-handle ABA reuse.
NoStaleSlotABA ==
    /\ \A f \in Forks : \A sg \in (forkOwned[f] \cup forkStaged[f]) :
           sg[1] \in LiveSlots /\ slotGen[sg[1]] = sg[2]
    /\ \A p \in Promos : \A sg \in promoHeld[p] :
           sg[1] \in LiveSlots /\ slotGen[sg[1]] = sg[2]

\* 3. Transitive closure completeness across base store, live forks, and promotions.
NoDanglingLiveClosure ==
    /\ Closure(basePubRoots) \subseteq baseBlocks
    /\ \A f \in Forks :
           forkState[f] \in {"live", "dehydrating"} =>
               Closure(forkRoots[f]) \subseteq (baseBlocks \cup LiveArenaBlocks)
    /\ \A p \in Promos :
           promoState[p] = "pinned" =>
               Closure(promoRoots[p]) \subseteq (baseBlocks \cup LiveArenaBlocks)

\* 4. Strict EpochScope non-escape.
EpochIsolation ==
    /\ \A f \in Forks : \A sg \in (forkOwned[f] \cup forkStaged[f]) :
           slotEpoch[sg[1]] = 0 \/ slotEpoch[sg[1]] = forkEpoch[f]
    /\ \A s \in LiveSlots : \A c \in slotChildren[s] :
           slotEpoch[c] = 0 \/ slotEpoch[c] = slotEpoch[s]

\* 5. Zero arena leaks at quiescence.
ZeroLeakAtQuiescence ==
    (/\ \A f \in Forks : forkState[f] = "idle"
     /\ \A p \in Promos : promoState[p] = "idle"
     /\ \A e \in Epochs : epochState[e] = "idle")
    => (LiveSlots = {})

=============================================================================
