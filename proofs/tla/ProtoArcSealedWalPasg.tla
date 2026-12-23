---------------------- MODULE ProtoArcSealedWalPasg ----------------------
(*
 * Formal TLA+ state machine for ProtoArc 0.5.5 `MmapSealedStore` v2:
 *   - `active.wal` (`sync_active()`): durable sub-slab writes without sealing a
 *     full slab, torn-tail crash tolerance, and idempotent replay after crash
 *     between sealing `<id>.idx` and truncating `active.wal`.
 *   - `PASG` (`global.idx`): fast-reopen global index stamped with the exact
 *     committed slab-id set (`pasgSlabs`), validating `pasgSlabs == DiskIdxSlabs`
 *     on reopen and falling back to per-slab `.idx` rebuild when stale.
 *   - Multi-step online physical slab compaction with `ReadGuard`-safe deferred
 *     unlink (`UnlinkIdx` before `UnlinkBin`) and closed-index tombstones
 *     preventing WAL or stale-PASG resurrection of reclaimed blocks.
 *)

EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Blocks,      \* Abstract content-addressed blocks (e.g., {"b1", "b2", "b3"})
    Slabs,       \* Physical slab IDs (e.g., {1, 2, 3})
    Guards,      \* Active ReadGuard / FrozenLeaf IDs (e.g., {"g1"})
    BUG_TRUST_STALE_PASG,          \* FALSE in 0.5.5; TRUE reproduces stale global.idx bug
    BUG_UNLINK_BEFORE_TARGET_SYNC, \* FALSE in 0.5.5; TRUE reproduces premature unlink data loss
    BUG_WAL_RESURRECT_RECLAIMED    \* FALSE in 0.5.5; TRUE reproduces WAL resurrecting GC'd block

SlabSym == Permutations(Slabs)

VARIABLES
    \* Physical slab files on disk & in-memory mapping state
    slabBin,        \* [Slabs -> SUBSET Blocks] blocks in `<id>.bin` (empty if no .bin file)
    slabIdx,        \* [Slabs -> BOOLEAN] whether committed `<id>.idx` exists on disk
    slabGen,        \* [Slabs -> Nat] monotonic slab incarnation (models never-reused u64 slab IDs)
    slabMapped,     \* [Slabs -> {"none", "live", "retired"}] in-memory mmap state

    \* Active WAL (`active.wal`)
    walMem,         \* SUBSET Blocks appended to active slab/WAL in memory
    walDisk,        \* SUBSET Blocks fsynced to `active.wal` on disk
    walTorn,        \* BOOLEAN: whether an unsynced torn tail exists on disk

    \* PASG (`global.idx`) on disk
    pasgExists,     \* BOOLEAN
    pasgStamp,      \* [Slabs -> Nat] monotonic slab stamp recorded in `global.idx` header
    pasgBlocks,     \* SUBSET Blocks indexed by `global.idx`

    \* Logical durable manifest & closed-index reclamation
    durPinned,      \* SUBSET Blocks currently pinned by durable PublishedManifest
    durReclaimed,   \* SUBSET Blocks persisted as reclaimed in manifests.bin

    \* Physical ReadGuards (`FrozenLeaf` / `Arc<SlabPin>`)
    guardActive,    \* [Guards -> BOOLEAN]
    guardSlab,      \* [Guards -> Slabs \cup {0}]
    guardBlock,     \* [Guards -> Blocks \cup {"NONE"}]

    \* Multi-step compaction progress (allows crash at EVERY intermediate step!)
    compVictim,     \* Slabs \cup {0}
    compTarget      \* Slabs \cup {0}

vars == <<
    slabBin, slabIdx, slabGen, slabMapped,
    walMem, walDisk, walTorn,
    pasgExists, pasgStamp, pasgBlocks,
    durPinned, durReclaimed,
    guardActive, guardSlab, guardBlock,
    compVictim, compTarget
>>

DiskCommittedSlabs == {s \in Slabs : slabIdx[s]}
DiskStamp          == [s \in Slabs |-> IF slabIdx[s] THEN slabGen[s] ELSE 0]
LiveMappedSlabs    == {s \in Slabs : slabMapped[s] = "live"}
VisibleMappedSlabs == {s \in Slabs : slabMapped[s] \in {"live", "retired"}}
LiveSealedBlocks   == UNION {slabBin[s] : s \in LiveMappedSlabs}
LiveLogicalBlocks  == (LiveSealedBlocks \cup walMem) \ durReclaimed

Init ==
    /\ slabBin      = [s \in Slabs |-> {}]
    /\ slabIdx      = [s \in Slabs |-> FALSE]
    /\ slabGen      = [s \in Slabs |-> 0]
    /\ slabMapped   = [s \in Slabs |-> "none"]
    /\ walMem       = {}
    /\ walDisk      = {}
    /\ walTorn      = FALSE
    /\ pasgExists   = FALSE
    /\ pasgStamp    = [s \in Slabs |-> 0]
    /\ pasgBlocks   = {}
    /\ durPinned    = {}
    /\ durReclaimed = {}
    /\ guardActive  = [g \in Guards |-> FALSE]
    /\ guardSlab    = [g \in Guards |-> 0]
    /\ guardBlock   = [g \in Guards |-> "NONE"]
    /\ compVictim   = 0
    /\ compTarget   = 0

\* 1. Write a new block `b` into active slab + unsynced WAL (may leave torn tail on crash).
WriteToActive(b) ==
    /\ b \notin LiveLogicalBlocks
    /\ walMem'       = walMem \cup {b}
    /\ walTorn'      = TRUE
    /\ durReclaimed' = durReclaimed \ {b}
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walDisk,
                   pasgExists, pasgStamp, pasgBlocks, durPinned,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 2. `sync_active()`: fsync `active.wal` and optionally pin newly synced blocks in manifest!
SyncActiveWal(pinNew) ==
    /\ walMem # {}
    /\ pinNew \subseteq (LiveLogicalBlocks)
    /\ walDisk'   = walDisk \cup walMem
    /\ walTorn'   = FALSE
    /\ durPinned' = durPinned \cup (pinNew \cap (LiveSealedBlocks \cup walDisk \cup walMem))
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walMem,
                   pasgExists, pasgStamp, pasgBlocks, durReclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 3a. Seal active slab into free slab `s`: writes `<s.bin>` and atomically renames `<s.idx>`.
\*     Notice `walDisk` is NOT truncated yet — crash here tests idempotent WAL replay!
SealActiveToSlab(s) ==
    /\ walMem # {}
    /\ slabMapped[s] = "none"
    /\ ~slabIdx[s]
    /\ slabBin[s] = {}
    /\ slabGen[s] < 2
    /\ s # compTarget
    /\ slabBin'    = [slabBin    EXCEPT ![s] = walMem]
    /\ slabIdx'    = [slabIdx    EXCEPT ![s] = TRUE]
    /\ slabGen'    = [slabGen    EXCEPT ![s] = @ + 1]
    /\ slabMapped' = [slabMapped EXCEPT ![s] = "live"]
    /\ walMem'     = {}
    /\ UNCHANGED <<walDisk, walTorn, pasgExists, pasgStamp, pasgBlocks,
                   durPinned, durReclaimed, guardActive, guardSlab, guardBlock,
                   compVictim, compTarget>>

\* 3b. Truncate `active.wal` once all its blocks are durably sealed in committed `.idx` slabs.
TruncateWal ==
    /\ walDisk # {}
    /\ walMem = {}
    /\ walDisk \subseteq UNION {slabBin[s] : s \in DiskCommittedSlabs}
    /\ walDisk' = {}
    /\ walTorn' = FALSE
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walMem,
                   pasgExists, pasgStamp, pasgBlocks, durPinned, durReclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 4. Atomically write `PASG` (`global.idx`) stamped with current monotonic `DiskStamp`.
WritePasg ==
    /\ pasgExists' = TRUE
    /\ pasgStamp'  = DiskStamp
    /\ pasgBlocks' = UNION {slabBin[s] : s \in DiskCommittedSlabs}
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walMem, walDisk, walTorn,
                   durPinned, durReclaimed, guardActive, guardSlab, guardBlock,
                   compVictim, compTarget>>

\* 5. Supersede a pinned root & run closed-index logical GC (adds unreachable blocks to
\*    `durReclaimed` AND removes them from active `walMem` atomically).
UnpinAndMarkReclaimed(b) ==
    /\ b \in durPinned
    /\ compVictim = 0
    /\ durPinned'    = durPinned \ {b}
    /\ durReclaimed' = durReclaimed \cup {b}
    /\ walMem'       = walMem \ {b}
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walDisk, walTorn,
                   pasgExists, pasgStamp, pasgBlocks,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 6. Acquire / Release physical ReadGuard (`FrozenLeaf`) on a live sealed slab.
AcquireReadGuard(g, s, b) ==
    /\ ~guardActive[g]
    /\ slabMapped[s] = "live"
    /\ b \in (slabBin[s] \ durReclaimed)
    /\ guardActive' = [guardActive EXCEPT ![g] = TRUE]
    /\ guardSlab'   = [guardSlab   EXCEPT ![g] = s]
    /\ guardBlock'  = [guardBlock  EXCEPT ![g] = b]
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walMem, walDisk, walTorn,
                   pasgExists, pasgStamp, pasgBlocks, durPinned, durReclaimed,
                   compVictim, compTarget>>

ReleaseReadGuard(g) ==
    /\ guardActive[g]
    /\ guardActive' = [guardActive EXCEPT ![g] = FALSE]
    /\ guardSlab'   = [guardSlab   EXCEPT ![g] = 0]
    /\ guardBlock'  = [guardBlock  EXCEPT ![g] = "NONE"]
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walMem, walDisk, walTorn,
                   pasgExists, pasgStamp, pasgBlocks, durPinned, durReclaimed,
                   compVictim, compTarget>>

\* 7a. Compaction Step 1: copy live blocks of `victim` into durable sealed `target`
\*     (unless victim has 0 live blocks, in which case retire directly).
CompactStart(victim, target) ==
    /\ compVictim = 0
    /\ slabMapped[victim] = "live"
    /\ (slabBin[victim] \cap durReclaimed) # {} \* victim has dead space worth compacting
    /\ LET live == slabBin[victim] \ durReclaimed
       IN
       IF live = {} THEN
           /\ slabMapped' = [slabMapped EXCEPT ![victim] = "retired"]
           /\ UNCHANGED <<slabBin, slabIdx, slabGen, compVictim, compTarget>>
       ELSE
           /\ victim # target
           /\ slabMapped[target] = "none"
           /\ ~slabIdx[target]
           /\ slabBin[target] = {}
           /\ slabGen[target] < 2
           /\ IF BUG_UNLINK_BEFORE_TARGET_SYNC THEN
                  \* BUG: unlinks victim.idx BEFORE target.idx is committed!
                  /\ slabIdx'    = [slabIdx    EXCEPT ![victim] = FALSE]
                  /\ slabMapped' = [slabMapped EXCEPT ![victim] = "retired"]
                  /\ compVictim' = victim
                  /\ compTarget' = target
                  /\ UNCHANGED <<slabBin, slabGen>>
              ELSE
                  \* SAFE 0.5.5: write & commit target.bin + target.idx FIRST!
                  /\ slabBin'    = [slabBin    EXCEPT ![target] = live]
                  /\ slabIdx'    = [slabIdx    EXCEPT ![target] = TRUE]
                  /\ slabGen'    = [slabGen    EXCEPT ![target] = @ + 1]
                  /\ slabMapped' = [slabMapped EXCEPT ![target] = "live", ![victim] = "retired"]
                  /\ compVictim' = 0
                  /\ compTarget' = 0
    /\ UNCHANGED <<walMem, walDisk, walTorn, pasgExists, pasgStamp, pasgBlocks,
                   durPinned, durReclaimed, guardActive, guardSlab, guardBlock>>

\* 7b. Deferred unlink of retired slab `s` (ONLY when zero ReadGuards hold `s`!):
\*     Removes `<s.idx>` FIRST, then `<s.bin>` in a separate crash-observable step!
UnlinkRetiredIdx(s) ==
    /\ slabMapped[s] = "retired"
    /\ slabIdx[s]
    /\ \A g \in Guards : ~(guardActive[g] /\ guardSlab[g] = s)
    /\ slabIdx' = [slabIdx EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<slabBin, slabGen, slabMapped, walMem, walDisk, walTorn,
                   pasgExists, pasgStamp, pasgBlocks, durPinned, durReclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

UnlinkRetiredBin(s) ==
    /\ slabMapped[s] = "retired"
    /\ ~slabIdx[s]
    /\ \A g \in Guards : ~(guardActive[g] /\ guardSlab[g] = s)
    /\ slabBin'    = [slabBin    EXCEPT ![s] = {}]
    /\ slabMapped' = [slabMapped EXCEPT ![s] = "none"]
    /\ compVictim' = IF compVictim = s THEN 0 ELSE compVictim
    /\ UNCHANGED <<slabIdx, slabGen, walMem, walDisk, walTorn,
                   pasgExists, pasgStamp, pasgBlocks, durPinned, durReclaimed,
                   guardActive, guardSlab, guardBlock, compTarget>>

\* 8. Crash & Reopen at ANY step!
\*    - Drops volatile `walMem`, `walTorn`, `guardActive`, `compVictim`/`compTarget`.
\*    - Removes orphan `.bin` files without `.idx`.
\*    - Loads `PASG` (`global.idx`) ONLY if `pasgExists /\ pasgStamp == DiskStamp`
\*      (unless `BUG_TRUST_STALE_PASG = TRUE`), otherwise rebuilds from committed `.idx` files.
\*    - Replays valid `walDisk` entries idempotently, skipping blocks already in committed slabs
\*      and respecting `durReclaimed` (unless `BUG_WAL_RESURRECT_RECLAIMED = TRUE`).
CrashAndRecover ==
    /\ LET committed == DiskCommittedSlabs
           usePasg   == pasgExists /\ (BUG_TRUST_STALE_PASG \/ pasgStamp = DiskStamp)
           sealedRec == IF usePasg THEN pasgBlocks
                        ELSE UNION {slabBin[s] : s \in committed}
           walReplay == IF BUG_WAL_RESURRECT_RECLAIMED THEN walDisk
                        ELSE walDisk \ durReclaimed
       IN
       /\ slabBin'      = [s \in Slabs |-> IF s \in committed THEN slabBin[s] ELSE {}]
       /\ slabMapped'   = [s \in Slabs |-> IF s \in committed THEN "live" ELSE "none"]
       /\ walMem'       = walReplay \ sealedRec
       /\ walDisk'      = walReplay \ sealedRec
       /\ walTorn'      = FALSE
       /\ pasgExists'   = usePasg
       /\ pasgStamp'    = IF usePasg THEN pasgStamp ELSE [s \in Slabs |-> 0]
       /\ pasgBlocks'   = IF usePasg THEN pasgBlocks ELSE {}
       /\ guardActive'  = [g \in Guards |-> FALSE]
       /\ guardSlab'    = [g \in Guards |-> 0]
       /\ guardBlock'   = [g \in Guards |-> "NONE"]
       /\ compVictim'   = 0
       /\ compTarget'   = 0
       /\ UNCHANGED <<slabIdx, slabGen, durPinned, durReclaimed>>

Next ==
    \/ \E b \in Blocks : WriteToActive(b) \/ UnpinAndMarkReclaimed(b)
    \/ \E p \in SUBSET Blocks : SyncActiveWal(p)
    \/ \E s \in Slabs : SealActiveToSlab(s) \/ UnlinkRetiredIdx(s) \/ UnlinkRetiredBin(s)
    \/ TruncateWal
    \/ WritePasg
    \/ \E g \in Guards, s \in Slabs, b \in Blocks : AcquireReadGuard(g, s, b)
    \/ \E g \in Guards : ReleaseReadGuard(g)
    \/ \E v, t \in Slabs : CompactStart(v, t)
    \/ CrashAndRecover

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

\* 1. Every durably pinned block is readable in the live store (surviving WAL, PASG,
\*    compaction, and arbitrary crash points!).
RecoveryMatchesDurable ==
    /\ durPinned \subseteq LiveLogicalBlocks
    /\ (pasgExists /\ BUG_TRUST_STALE_PASG) => (durPinned \subseteq (pasgBlocks \cup walDisk))

\* 2. Zero use-after-unmap: every active ReadGuard points to a mapped slab holding its block.
NoUseAfterUnmap ==
    \A g \in Guards :
        guardActive[g] =>
            /\ guardSlab[g] \in VisibleMappedSlabs
            /\ guardBlock[g] \in slabBin[guardSlab[g]]

\* 3. Closed-index non-resurrection: no reclaimed block is ever resurrected into active WAL
\*    or live logical view unless explicitly re-written.
NoZombieResurrection ==
    (walMem \cap durReclaimed) = {}

=============================================================================
