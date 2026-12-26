---------------------- MODULE ProtoArcSealedWalPasg ----------------------
(*
 * Formal TLA+ state machine for ProtoArc 0.7.1 `MmapProtectedSlab` +
 * `ProtectedSlabProvider`:
 *   - `active.wal` + `PMWD` single-`fsync` incremental metadata delta frames:
 *     `SyncActiveWal` commits both chunk bytes and manifest/unreclaimed deltas
 *     to `active.wal` in 1 `fsync` without rewriting `manifests.bin`
 *     (`ckptPinned`, `ckptReclaimed`), while `SealActiveToSlab` / `TruncateWal`
 *     refuse to clear `active.wal` while `walHasMeta` holds uncheckpointed
 *     `PMWD` frames (`clear_wal = !w.wal_has_meta`).
 *   - `SyncMode::Buffered` (`bufBlocks`, `pendingUnreclaimed`) vs.
 *     `SyncMode::Synced` (`PMWD`) vs. full `CheckpointManifests`
 *     (`manifests.bin` + `PASG` v2 `global.idx`, clearing `active.wal` strictly
 *     after `manifests.bin` is durable).
 *   - `PASG` v2 (`global.idx`) zero-heap `PROT_READ` mmapped base (`pasgBlocks`)
 *     plus post-open in-memory `pasgDelta` overlay merged on `WritePasg` or
 *     checkpoint, validating `pasgStamp == DiskStamp` on reopen.
 *   - Multi-step online physical slab compaction with `ReadGuard`-safe deferred
 *     unlink (`UnlinkRetiredIdx` before `UnlinkRetiredBin`) and closed-index
 *     tombstones preventing WAL or stale-PASG resurrection of reclaimed blocks.
 *)

EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Blocks,      \* Abstract content-addressed blocks (e.g., {"b1", "b2"})
    Slabs,       \* Physical slab IDs (e.g., {sl1, sl2, sl3})
    Guards,      \* Active ReadGuard / FrozenLeaf IDs (e.g., {"g1"})
    BUG_TRUST_STALE_PASG,          \* FALSE in 0.7.1; TRUE trusts stale global.idx
    BUG_UNLINK_BEFORE_TARGET_SYNC, \* FALSE in 0.7.1; TRUE unlinks victim before target syncs
    BUG_WAL_RESURRECT_RECLAIMED,   \* FALSE in 0.7.1; TRUE replays GC'd WAL block
    BUG_CLEAR_WAL_WITH_PMWD,       \* FALSE in 0.7.1; TRUE truncates active.wal while walHasMeta
    BUG_DROP_PENDING_UNRECLAIMED   \* FALSE in 0.7.1; TRUE forgets Buffered pendingUnreclaimed

SlabSym == Permutations(Slabs)

VARIABLES
    \* Physical slab files on disk & in-memory mapping state
    slabBin,        \* [Slabs -> SUBSET Blocks] blocks in `<id>.bin`
    slabIdx,        \* [Slabs -> BOOLEAN] whether committed `<id>.idx` exists on disk
    slabGen,        \* [Slabs -> Nat] monotonic slab incarnation
    slabMapped,     \* [Slabs -> {"none", "live", "retired"}] in-memory mmap state

    \* Active WAL (`active.wal`: chunk frames + `PMWD` metadata delta frames)
    walMem,             \* SUBSET Blocks appended to active slab/WAL in memory
    walDisk,            \* SUBSET Blocks fsynced to `active.wal` on disk
    walTorn,            \* BOOLEAN: unsynced torn tail exists on disk
    walHasMeta,         \* BOOLEAN: uncheckpointed `PMWD` metadata frames live in `active.wal`
    walMetaPinned,      \* SUBSET Blocks pinned by latest `PMWD` frame in `active.wal`
    walMetaUnreclaimed, \* SUBSET Blocks unreclaimed by `PMWD` frames since last checkpoint

    \* `PASG` v2 (`global.idx`) on disk + in-memory post-open `delta` overlay
    pasgExists,     \* BOOLEAN
    pasgStamp,      \* [Slabs -> Nat] monotonic slab stamp recorded in `global.idx` header
    pasgBlocks,     \* SUBSET Blocks indexed by mmapped `global.idx`
    pasgDelta,      \* SUBSET Blocks added to in-memory `IndexState::delta` since last PASG merge

    \* Checkpointed `manifests.bin` on disk vs. live in-memory `SealedMeta`
    ckptPinned,         \* SUBSET Blocks persisted in `manifests.bin`
    ckptReclaimed,      \* SUBSET Blocks persisted as tombstones in `manifests.bin`
    memPinned,          \* SUBSET Blocks currently pinned in live memory (incl. Buffered)
    memReclaimed,       \* SUBSET Blocks currently tombstoned in live memory
    bufBlocks,          \* SUBSET Blocks committed via `SyncMode::Buffered` not yet in WAL/slab
    pendingUnreclaimed, \* SUBSET Blocks unreclaimed via `SyncMode::Buffered` not yet on disk

    \* Physical ReadGuards (`FrozenLeaf` / `Arc<SlabPin>`)
    guardActive,    \* [Guards -> BOOLEAN]
    guardSlab,      \* [Guards -> Slabs \cup {0}]
    guardBlock,     \* [Guards -> Blocks \cup {"NONE"}]

    \* Multi-step compaction progress (allows crash at EVERY intermediate step!)
    compVictim,     \* Slabs \cup {0}
    compTarget      \* Slabs \cup {0}

vars == <<
    slabBin, slabIdx, slabGen, slabMapped,
    walMem, walDisk, walTorn, walHasMeta, walMetaPinned, walMetaUnreclaimed,
    pasgExists, pasgStamp, pasgBlocks, pasgDelta,
    ckptPinned, ckptReclaimed, memPinned, memReclaimed, bufBlocks, pendingUnreclaimed,
    guardActive, guardSlab, guardBlock,
    compVictim, compTarget
>>

DiskCommittedSlabs == {s \in Slabs : slabIdx[s]}
DiskStamp          == [s \in Slabs |-> IF slabIdx[s] THEN slabGen[s] ELSE 0]
LiveMappedSlabs    == {s \in Slabs : slabMapped[s] = "live"}
VisibleMappedSlabs == {s \in Slabs : slabMapped[s] \in {"live", "retired"}}
LiveSealedBlocks   == UNION {slabBin[s] : s \in LiveMappedSlabs}
LiveLogicalBlocks  == ((LiveSealedBlocks \cup walMem) \ memReclaimed) \cup bufBlocks

\* Effective durable metadata recoverable from `manifests.bin` + `PMWD` frames in `active.wal`.
DurPinned ==
    IF walHasMeta THEN walMetaPinned ELSE ckptPinned
DurReclaimed ==
    IF walHasMeta THEN (ckptReclaimed \ walMetaUnreclaimed) ELSE ckptReclaimed
DiskDurableBlocks ==
    ((UNION {slabBin[s] : s \in DiskCommittedSlabs}) \cup walDisk) \ DurReclaimed

Init ==
    /\ slabBin            = [s \in Slabs |-> {}]
    /\ slabIdx            = [s \in Slabs |-> FALSE]
    /\ slabGen            = [s \in Slabs |-> 0]
    /\ slabMapped         = [s \in Slabs |-> "none"]
    /\ walMem             = {}
    /\ walDisk            = {}
    /\ walTorn            = FALSE
    /\ walHasMeta         = FALSE
    /\ walMetaPinned      = {}
    /\ walMetaUnreclaimed = {}
    /\ pasgExists         = FALSE
    /\ pasgStamp          = [s \in Slabs |-> 0]
    /\ pasgBlocks         = {}
    /\ pasgDelta          = {}
    /\ ckptPinned         = {}
    /\ ckptReclaimed      = {}
    /\ memPinned          = {}
    /\ memReclaimed       = {}
    /\ bufBlocks          = {}
    /\ pendingUnreclaimed = {}
    /\ guardActive        = [g \in Guards |-> FALSE]
    /\ guardSlab          = [g \in Guards |-> 0]
    /\ guardBlock         = [g \in Guards |-> "NONE"]
    /\ compVictim         = 0
    /\ compTarget         = 0

\* 1a. Write a block directly to active slab/unsynced WAL (torn-tail crash test).
WriteToActive(b) ==
    /\ b \notin LiveLogicalBlocks
    /\ walMem'             = walMem \cup {b}
    /\ walTorn'            = TRUE
    /\ IF b \in memReclaimed THEN
           /\ memReclaimed'       = memReclaimed \ {b}
           /\ pendingUnreclaimed' = pendingUnreclaimed \cup {b}
       ELSE
           UNCHANGED <<memReclaimed, pendingUnreclaimed>>
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped,
                   walDisk, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                   pasgExists, pasgStamp, pasgBlocks, pasgDelta,
                   ckptPinned, ckptReclaimed, memPinned, bufBlocks,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 1b. `SyncMode::Buffered` commit: stages `b` (including re-insertion of a reclaimed
\*     block!) and pins `b` in memory without touching `active.wal` or `manifests.bin`.
CommitBuffered(b) ==
    /\ compVictim = 0
    /\ LET wasRec == b \in memReclaimed
       IN
       /\ bufBlocks'          = IF wasRec \/ b \notin (LiveSealedBlocks \cup walMem)
                                THEN bufBlocks \cup {b}
                                ELSE bufBlocks
       /\ memReclaimed'       = memReclaimed \ {b}
       /\ pendingUnreclaimed' = IF wasRec THEN pendingUnreclaimed \cup {b}
                                ELSE pendingUnreclaimed
       /\ memPinned'          = memPinned \cup {b}
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped,
                   walMem, walDisk, walTorn, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                   pasgExists, pasgStamp, pasgBlocks, pasgDelta,
                   ckptPinned, ckptReclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 2. `SyncMode::Synced` single-`fsync` `PMWD` commit (`sync_active_with_meta`):
\*    flushes buffered + active blocks and appends a `PMWD` metadata delta frame to
\*    `active.wal` WITHOUT rewriting `manifests.bin`.
SyncActiveWal(pinNew) ==
    /\ (walMem # {} \/ bufBlocks # {} \/ memPinned # DurPinned \/ pendingUnreclaimed # {})
    /\ pinNew \subseteq (LiveLogicalBlocks)
    /\ LET nextPinned == memPinned \cup pinNew
           newChunks  == walMem \cup (bufBlocks \ LiveSealedBlocks)
           nextUnrec  == IF BUG_DROP_PENDING_UNRECLAIMED
                         THEN walMetaUnreclaimed
                         ELSE walMetaUnreclaimed \cup pendingUnreclaimed
       IN
       /\ walMem'             = newChunks
       /\ walDisk'            = walDisk \cup newChunks
       /\ walTorn'            = FALSE
       /\ walHasMeta'         = TRUE
       /\ walMetaPinned'      = nextPinned
       /\ walMetaUnreclaimed' = nextUnrec
       /\ memPinned'          = nextPinned
       /\ bufBlocks'          = {}
       /\ pendingUnreclaimed' = {}
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped,
                   pasgExists, pasgStamp, pasgBlocks, pasgDelta,
                   ckptPinned, ckptReclaimed, memReclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 3a. Seal active slab into free slab `s`: writes `<s.bin>`, renames `<s.idx>`, and
\*     records newly sealed blocks in `pasgDelta` (`IndexState::delta`).
\*     `active.wal` is NOT truncated here so crashes test idempotent WAL replay!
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
    /\ pasgDelta'  = pasgDelta \cup walMem
    /\ walMem'     = {}
    /\ UNCHANGED <<walDisk, walTorn, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                   pasgExists, pasgStamp, pasgBlocks,
                   ckptPinned, ckptReclaimed, memPinned, memReclaimed,
                   bufBlocks, pendingUnreclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 3b. Truncate `active.wal` once all chunk entries are in committed `.idx` slabs AND
\*     no uncheckpointed `PMWD` metadata frames remain (`!wal_has_meta`).
TruncateWal ==
    /\ (walDisk # {} \/ (BUG_CLEAR_WAL_WITH_PMWD /\ walHasMeta))
    /\ walMem = {}
    /\ walDisk \subseteq UNION {slabBin[s] : s \in DiskCommittedSlabs}
    /\ (BUG_CLEAR_WAL_WITH_PMWD \/ ~walHasMeta)
    /\ walDisk'            = {}
    /\ walTorn'            = FALSE
    /\ walHasMeta'         = FALSE
    /\ walMetaPinned'      = {}
    /\ walMetaUnreclaimed' = {}
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walMem,
                   pasgExists, pasgStamp, pasgBlocks, pasgDelta,
                   ckptPinned, ckptReclaimed, memPinned, memReclaimed,
                   bufBlocks, pendingUnreclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 4a. Merge `pasgDelta` into zero-heap mmapped `PASG` v2 (`global.idx`) stamped with `DiskStamp`.
WritePasg ==
    /\ pasgExists' = TRUE
    /\ pasgStamp'  = DiskStamp
    /\ pasgBlocks' = UNION {slabBin[s] : s \in DiskCommittedSlabs}
    /\ pasgDelta'  = {}
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped,
                   walMem, walDisk, walTorn, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                   ckptPinned, ckptReclaimed, memPinned, memReclaimed,
                   bufBlocks, pendingUnreclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 4b. Full `flush_and_persist_meta` checkpoint (`provider.sync()` / threshold):
\*     flushes buffered + WAL chunks, writes `PASG` v2 + `manifests.bin`, and only THEN
\*     clears `active.wal` (`PMWD` + chunk frames).
CheckpointManifests ==
    /\ compVictim = 0
    /\ walMem = {}
    /\ bufBlocks = {}
    /\ walDisk \subseteq UNION {slabBin[s] : s \in DiskCommittedSlabs}
    /\ pasgExists'         = TRUE
    /\ pasgStamp'          = DiskStamp
    /\ pasgBlocks'         = UNION {slabBin[s] : s \in DiskCommittedSlabs}
    /\ pasgDelta'          = {}
    /\ ckptPinned'         = memPinned
    /\ ckptReclaimed'      = IF BUG_DROP_PENDING_UNRECLAIMED
                             THEN ckptReclaimed \cup memReclaimed
                             ELSE memReclaimed
    /\ walDisk'            = {}
    /\ walTorn'            = FALSE
    /\ walHasMeta'         = FALSE
    /\ walMetaPinned'      = {}
    /\ walMetaUnreclaimed' = {}
    /\ pendingUnreclaimed' = {}
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walMem,
                   memPinned, memReclaimed, bufBlocks,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 5. Supersede a durably pinned root & run closed-index logical GC:
\*    persists `manifests.bin` (`ckptPinned`, `ckptReclaimed`) and drops `b` from
\*    active `walMem`, while leaving append-only `walDisk` chunk frames untouched
\*    until `TruncateWal` / `CheckpointManifests` so crashes test non-resurrection.
UnpinAndMarkReclaimed(b) ==
    /\ b \in DurPinned
    /\ memPinned = DurPinned
    /\ compVictim = 0
    /\ bufBlocks = {}
    /\ pendingUnreclaimed = {}
    /\ LET nextPinned == DurPinned \ {b}
           nextRec    == DurReclaimed \cup {b}
       IN
       /\ memPinned'          = nextPinned
       /\ memReclaimed'       = nextRec
       /\ walMem'             = walMem \ {b}
       /\ ckptPinned'         = nextPinned
       /\ ckptReclaimed'      = nextRec
       /\ walHasMeta'         = FALSE
       /\ walMetaPinned'      = {}
       /\ walMetaUnreclaimed' = {}
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped, walDisk, walTorn,
                   pasgExists, pasgStamp, pasgBlocks, pasgDelta,
                   bufBlocks, pendingUnreclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

\* 6. Acquire / Release physical ReadGuard (`FrozenLeaf`) on a live sealed slab.
AcquireReadGuard(g, s, b) ==
    /\ ~guardActive[g]
    /\ slabMapped[s] = "live"
    /\ b \in (slabBin[s] \ memReclaimed)
    /\ guardActive' = [guardActive EXCEPT ![g] = TRUE]
    /\ guardSlab'   = [guardSlab   EXCEPT ![g] = s]
    /\ guardBlock'  = [guardBlock  EXCEPT ![g] = b]
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped,
                   walMem, walDisk, walTorn, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                   pasgExists, pasgStamp, pasgBlocks, pasgDelta,
                   ckptPinned, ckptReclaimed, memPinned, memReclaimed,
                   bufBlocks, pendingUnreclaimed, compVictim, compTarget>>

ReleaseReadGuard(g) ==
    /\ guardActive[g]
    /\ guardActive' = [guardActive EXCEPT ![g] = FALSE]
    /\ guardSlab'   = [guardSlab   EXCEPT ![g] = 0]
    /\ guardBlock'  = [guardBlock  EXCEPT ![g] = "NONE"]
    /\ UNCHANGED <<slabBin, slabIdx, slabGen, slabMapped,
                   walMem, walDisk, walTorn, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                   pasgExists, pasgStamp, pasgBlocks, pasgDelta,
                   ckptPinned, ckptReclaimed, memPinned, memReclaimed,
                   bufBlocks, pendingUnreclaimed, compVictim, compTarget>>

\* 7a. Compaction Step 1: copy live blocks of `victim` into durable sealed `target`
\*     before retiring `victim`.
CompactStart(victim, target) ==
    /\ compVictim = 0
    /\ bufBlocks = {}
    /\ slabMapped[victim] = "live"
    /\ (slabBin[victim] \cap memReclaimed) # {}
    /\ LET live == slabBin[victim] \ memReclaimed
       IN
       IF live = {} THEN
           /\ slabMapped' = [slabMapped EXCEPT ![victim] = "retired"]
           /\ UNCHANGED <<slabBin, slabIdx, slabGen, pasgDelta, compVictim, compTarget>>
       ELSE
           /\ victim # target
           /\ slabMapped[target] = "none"
           /\ ~slabIdx[target]
           /\ slabBin[target] = {}
           /\ slabGen[target] < 2
           /\ IF BUG_UNLINK_BEFORE_TARGET_SYNC THEN
                  /\ slabIdx'    = [slabIdx    EXCEPT ![victim] = FALSE]
                  /\ slabMapped' = [slabMapped EXCEPT ![victim] = "retired"]
                  /\ compVictim' = victim
                  /\ compTarget' = target
                  /\ UNCHANGED <<slabBin, slabGen, pasgDelta>>
              ELSE
                  /\ slabBin'    = [slabBin    EXCEPT ![target] = live]
                  /\ slabIdx'    = [slabIdx    EXCEPT ![target] = TRUE]
                  /\ slabGen'    = [slabGen    EXCEPT ![target] = @ + 1]
                  /\ slabMapped' = [slabMapped EXCEPT ![target] = "live", ![victim] = "retired"]
                  /\ pasgDelta'  = pasgDelta \cup live
                  /\ compVictim' = 0
                  /\ compTarget' = 0
    /\ UNCHANGED <<walMem, walDisk, walTorn, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                   pasgExists, pasgStamp, pasgBlocks,
                   ckptPinned, ckptReclaimed, memPinned, memReclaimed,
                   bufBlocks, pendingUnreclaimed, guardActive, guardSlab, guardBlock>>

\* 7b. Deferred unlink of retired slab `s` (ONLY when zero ReadGuards hold `s`!):
UnlinkRetiredIdx(s) ==
    /\ slabMapped[s] = "retired"
    /\ slabIdx[s]
    /\ \A g \in Guards : ~(guardActive[g] /\ guardSlab[g] = s)
    /\ slabIdx' = [slabIdx EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<slabBin, slabGen, slabMapped,
                   walMem, walDisk, walTorn, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                   pasgExists, pasgStamp, pasgBlocks, pasgDelta,
                   ckptPinned, ckptReclaimed, memPinned, memReclaimed,
                   bufBlocks, pendingUnreclaimed,
                   guardActive, guardSlab, guardBlock, compVictim, compTarget>>

UnlinkRetiredBin(s) ==
    /\ slabMapped[s] = "retired"
    /\ ~slabIdx[s]
    /\ \A g \in Guards : ~(guardActive[g] /\ guardSlab[g] = s)
    /\ slabBin'    = [slabBin    EXCEPT ![s] = {}]
    /\ slabMapped' = [slabMapped EXCEPT ![s] = "none"]
    /\ compVictim' = IF compVictim = s THEN 0 ELSE compVictim
    /\ UNCHANGED <<slabIdx, slabGen,
                   walMem, walDisk, walTorn, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                   pasgExists, pasgStamp, pasgBlocks, pasgDelta,
                   ckptPinned, ckptReclaimed, memPinned, memReclaimed,
                   bufBlocks, pendingUnreclaimed,
                   guardActive, guardSlab, guardBlock, compTarget>>

\* 8. Crash & Reopen at ANY step:
\*    - Drops volatile `walMem`, `walTorn`, `pasgDelta`, `bufBlocks`, `pendingUnreclaimed`,
\*      `guardActive`, `compVictim`/`compTarget`.
\*    - Recovers `manifests.bin` + durable `PMWD` frames (`DurPinned`, `DurReclaimed`).
\*    - Loads `PASG` v2 (`global.idx`) iff `pasgExists /\ pasgStamp == DiskStamp`
\*      (unless `BUG_TRUST_STALE_PASG`), otherwise rebuilds from committed `.idx` files.
\*    - Replays valid `walDisk` chunk entries idempotently respecting `DurReclaimed`.
CrashAndRecover ==
    /\ LET committed == DiskCommittedSlabs
           recPin    == DurPinned
           recTomb   == DurReclaimed
           usePasg   == pasgExists /\ (BUG_TRUST_STALE_PASG \/ pasgStamp = DiskStamp)
           sealedRec == IF usePasg THEN pasgBlocks
                        ELSE UNION {slabBin[s] : s \in committed}
           walReplay == IF BUG_WAL_RESURRECT_RECLAIMED THEN walDisk
                        ELSE walDisk \ recTomb
       IN
       /\ slabBin'            = [s \in Slabs |-> IF s \in committed THEN slabBin[s] ELSE {}]
       /\ slabMapped'         = [s \in Slabs |-> IF s \in committed THEN "live" ELSE "none"]
       /\ walMem'             = walReplay \ sealedRec
       /\ walDisk'            = walReplay \ sealedRec
       /\ walTorn'            = FALSE
       /\ pasgExists'         = usePasg
       /\ pasgStamp'          = IF usePasg THEN pasgStamp ELSE [s \in Slabs |-> 0]
       /\ pasgBlocks'         = IF usePasg THEN pasgBlocks ELSE {}
       /\ pasgDelta'          = {}
       /\ memPinned'          = recPin
       /\ memReclaimed'       = recTomb
       /\ bufBlocks'          = {}
       /\ pendingUnreclaimed' = {}
       /\ guardActive'        = [g \in Guards |-> FALSE]
       /\ guardSlab'          = [g \in Guards |-> 0]
       /\ guardBlock'         = [g \in Guards |-> "NONE"]
       /\ compVictim'         = 0
       /\ compTarget'         = 0
       /\ UNCHANGED <<slabIdx, slabGen, walHasMeta, walMetaPinned, walMetaUnreclaimed,
                      ckptPinned, ckptReclaimed>>

Next ==
    \/ \E b \in Blocks : WriteToActive(b) \/ CommitBuffered(b) \/ UnpinAndMarkReclaimed(b)
    \/ \E p \in SUBSET Blocks : SyncActiveWal(p)
    \/ \E s \in Slabs : SealActiveToSlab(s) \/ UnlinkRetiredIdx(s) \/ UnlinkRetiredBin(s)
    \/ TruncateWal
    \/ WritePasg
    \/ CheckpointManifests
    \/ \E g \in Guards, s \in Slabs, b \in Blocks : AcquireReadGuard(g, s, b)
    \/ \E g \in Guards : ReleaseReadGuard(g)
    \/ \E v, t \in Slabs : CompactStart(v, t)
    \/ CrashAndRecover

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

\* 1. Every live pinned block is readable in memory, every durably pinned block
\*    (`manifests.bin` + `PMWD` frames) is readable on disk, and stale `PASG`
\*    never hides durably committed blocks.
RecoveryMatchesDurable ==
    /\ memPinned \subseteq LiveLogicalBlocks
    /\ DurPinned \subseteq DiskDurableBlocks
    /\ (pasgExists /\ BUG_TRUST_STALE_PASG) =>
           (DurPinned \subseteq ((pasgBlocks \cup walDisk) \ DurReclaimed))

\* 2. Zero use-after-unmap: every active ReadGuard points to a mapped slab holding its block.
NoUseAfterUnmap ==
    \A g \in Guards :
        guardActive[g] =>
            /\ guardSlab[g] \in VisibleMappedSlabs
            /\ guardBlock[g] \in slabBin[guardSlab[g]]

\* 3. Closed-index non-resurrection: no reclaimed block is resurrected into active WAL
\*    or durable pinned set.
NoZombieResurrection ==
    /\ (walMem \cap memReclaimed) = {}
    /\ (DurPinned \cap DurReclaimed) = {}

=============================================================================
