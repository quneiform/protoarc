-------------------- MODULE ProtoArcRegionSingleflight --------------------
(*
 * Formal TLA+ state machine for ProtoArc 0.7.1 `DerivedCache<V>` +
 * `RegionMemoStore<V>` (`crates/protoarc-tree/src/functor.rs`):
 *
 *   - Concurrent singleflight coalescing (`get_or_compute_by_region`):
 *     * Fast-path cache hit updates MRU position.
 *     * Cache miss with no active `InFlightSlot` elects a single leader thread.
 *     * Concurrent callers for the same `region_hash` join the active slot's
 *       condition variable (`Action::Wait(slot)`) rather than recomputing.
 *     * Leader `Ok` atomically inserts into `entries`, removes the slot from
 *       `inflight` (guarded by `Arc::ptr_eq` slot identity), enforces LRU
 *       capacity, marks the slot `Ready`, and wakes all waiters.
 *     * Leader `Err` or panic triggers RAII `InFlightGuard::drop`, removing the
 *       `inflight` entry, marking the slot `Failed`, and waking all waiters to
 *       retry without deadlocking.
 *   - Cut-pinned retention (`pin_cut`, `release_cut`, `reclaim_unpinned`) with
 *     bounded LRU capacity (`with_max_entries`):
 *     * `PinSafety`: no cached `region_hash` with `pinCount[k] > 0` is ever
 *       evicted by LRU capacity overflow or `reclaim_unpinned()`.
 *     * Setting `BUG_LRU_IGNORES_CUT_PINS = TRUE` reproduces the exact pre-fix
 *       0.7.1 bug where `RegionMemoInner::enforce_capacity` omitted the
 *       `!self.pinned.contains_key(&k)` filter.
 *     * Setting `BUG_GUARD_NO_WAKE = TRUE` reproduces stranded waiters when a
 *       failing/panicking leader omits `InFlightGuard` wakeup.
 *)

EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Keys,                       \* e.g. {"k1", "k2", "k3"}
    Threads,                    \* e.g. {"t1", "t2"}
    Cuts,                       \* e.g. {1, 2}
    MaxEntries,                 \* Bounded LRU capacity, e.g. 2
    MaxFlights,                 \* Finite bound on distinct flights per trace, e.g. 3
    BUG_LRU_IGNORES_CUT_PINS,   \* FALSE in fixed 0.7.1; TRUE reproduces pin-eviction bug
    BUG_GUARD_NO_WAKE           \* FALSE in 0.7.1; TRUE reproduces missing RAII failure wakeup

\* Sequence helpers for exact finite-state LRU ordering (head = oldest, tail = MRU).
RemoveKey(seq, k) ==
    SelectSeq(seq, LAMBDA x : x # k)

TouchMru(seq, k) ==
    Append(RemoveKey(seq, k), k)

\* Choose the oldest evictable victim in `seq` (protecting `protect` and, unless
\* `BUG_LRU_IGNORES_CUT_PINS = TRUE`, any Cut-pinned key with `pins[x] > 0`).
EvictIfOverCap(seq, cap, protect, pins) ==
    IF Len(seq) <= cap THEN seq
    ELSE
        LET candidates == SelectSeq(
                seq,
                LAMBDA x : x # protect /\ (BUG_LRU_IGNORES_CUT_PINS \/ pins[x] = 0))
        IN IF Len(candidates) = 0 THEN seq
           ELSE RemoveKey(seq, Head(candidates))

ElementsOf(seq) == {seq[i] : i \in 1..Len(seq)}

VARIABLES
    lruOrder,       \* Seq(Keys): resident cached entries in exact LRU->MRU order
    inflight,       \* [Keys -> 0..MaxFlights]: active flight ID per key (0 = none)
    flightState,    \* [1..MaxFlights -> {"unused", "pending", "ready", "failed"}]
    nextFlight,     \* 1..(MaxFlights + 1)
    cutPins,        \* [Cuts -> SUBSET Keys]
    pinCount,       \* [Keys -> Nat]
    pinnedResident, \* SUBSET Keys: ghost set of keys inserted/present while pinned
    pc,             \* [Threads -> {"idle", "leader", "waiter", "done_hit", "done_miss", "done_err"}]
    tKey,           \* [Threads -> Keys \cup {"NONE"}]
    tFlight         \* [Threads -> 0..MaxFlights]

vars == <<
    lruOrder, inflight, flightState, nextFlight,
    cutPins, pinCount, pinnedResident,
    pc, tKey, tFlight
>>

CacheSet == ElementsOf(lruOrder)

Init ==
    /\ lruOrder       = <<>>
    /\ inflight       = [k \in Keys |-> 0]
    /\ flightState    = [f \in 1..MaxFlights |-> "unused"]
    /\ nextFlight     = 1
    /\ cutPins        = [c \in Cuts |-> {}]
    /\ pinCount       = [k \in Keys |-> 0]
    /\ pinnedResident = {}
    /\ pc             = [t \in Threads |-> "idle"]
    /\ tKey           = [t \in Threads |-> "NONE"]
    /\ tFlight        = [t \in Threads |-> 0]

\* 1. `DerivedCache::pin_cut(c, k)`: pins `k` under Cut `c`.
PinCut(c, k) ==
    /\ k \notin cutPins[c]
    /\ cutPins'        = [cutPins  EXCEPT ![c] = @ \cup {k}]
    /\ pinCount'       = [pinCount EXCEPT ![k] = @ + 1]
    /\ pinnedResident' = IF k \in CacheSet THEN pinnedResident \cup {k} ELSE pinnedResident
    /\ UNCHANGED <<lruOrder, inflight, flightState, nextFlight, pc, tKey, tFlight>>

\* 2. `DerivedCache::release_cut(c)`: decrements pin counts and immediately evicts
\*    any key whose pin count drops to 0.
ReleaseCut(c) ==
    /\ cutPins[c] # {}
    /\ LET held      == cutPins[c]
           nextPins  == [k \in Keys |-> IF k \in held THEN pinCount[k] - 1 ELSE pinCount[k]]
           unpinned  == {k \in held : nextPins[k] = 0}
           nextOrder == SelectSeq(lruOrder, LAMBDA x : x \notin unpinned)
       IN
       /\ cutPins'        = [cutPins EXCEPT ![c] = {}]
       /\ pinCount'       = nextPins
       /\ lruOrder'       = nextOrder
       /\ pinnedResident' = pinnedResident \ unpinned
    /\ UNCHANGED <<inflight, flightState, nextFlight, pc, tKey, tFlight>>

\* 3. `DerivedCache::reclaim_unpinned()`: evicts every unpinned entry while preserving all
\*    entries with `pinCount[k] > 0`.
ReclaimUnpinned ==
    /\ lruOrder' = SelectSeq(lruOrder, LAMBDA x : pinCount[x] > 0)
    /\ UNCHANGED <<inflight, flightState, nextFlight, cutPins, pinCount, pinnedResident,
                   pc, tKey, tFlight>>

\* 4. `get_or_compute_by_region(k)`: hit fast-path, coalesce onto active flight, or elect leader.
BeginGetOrCompute(t, k) ==
    /\ pc[t] = "idle"
    /\ IF k \in CacheSet THEN
           /\ lruOrder' = TouchMru(lruOrder, k)
           /\ pc'       = [pc      EXCEPT ![t] = "done_hit"]
           /\ tKey'     = [tKey    EXCEPT ![t] = k]
           /\ tFlight'  = [tFlight EXCEPT ![t] = 0]
           /\ UNCHANGED <<inflight, flightState, nextFlight>>
       ELSE IF inflight[k] # 0 THEN
           /\ pc'      = [pc      EXCEPT ![t] = "waiter"]
           /\ tKey'    = [tKey    EXCEPT ![t] = k]
           /\ tFlight' = [tFlight EXCEPT ![t] = inflight[k]]
           /\ UNCHANGED <<lruOrder, inflight, flightState, nextFlight>>
       ELSE
           /\ nextFlight <= MaxFlights
           /\ LET fid == nextFlight IN
              /\ inflight'    = [inflight    EXCEPT ![k]   = fid]
              /\ flightState' = [flightState EXCEPT ![fid] = "pending"]
              /\ nextFlight'  = nextFlight + 1
              /\ pc'          = [pc          EXCEPT ![t]   = "leader"]
              /\ tKey'        = [tKey        EXCEPT ![t]   = k]
              /\ tFlight'     = [tFlight     EXCEPT ![t]   = fid]
              /\ UNCHANGED lruOrder
    /\ UNCHANGED <<cutPins, pinCount, pinnedResident>>

\* 5a. Leader `compute()` succeeds: atomically inserts `k`, clears `inflight[k]`
\*     (checking `Arc::ptr_eq` slot identity), enforces bounded LRU capacity, and wakes waiters.
LeaderPublishOk(t) ==
    /\ pc[t] = "leader"
    /\ LET k        == tKey[t]
           fid      == tFlight[t]
           inserted == TouchMru(lruOrder, k)
           bounded  == EvictIfOverCap(inserted, MaxEntries, k, pinCount)
       IN
       /\ lruOrder'       = bounded
       /\ inflight'       = [inflight EXCEPT ![k] = IF @ = fid THEN 0 ELSE @]
       /\ flightState'    = [flightState EXCEPT ![fid] = "ready"]
       /\ pinnedResident' = IF pinCount[k] > 0 THEN pinnedResident \cup {k} ELSE pinnedResident
       /\ pc'             = [pc EXCEPT ![t] = "done_miss"]
    /\ UNCHANGED <<nextFlight, cutPins, pinCount, tKey, tFlight>>

\* 5b. Leader `compute()` returns `Err` or panics: RAII `InFlightGuard::drop` clears
\*     `inflight[k]` (with `Arc::ptr_eq` check), marks slot `Failed`, and wakes waiters.
LeaderFailOrPanic(t) ==
    /\ pc[t] = "leader"
    /\ LET k   == tKey[t]
           fid == tFlight[t]
       IN
       /\ inflight'    = [inflight EXCEPT ![k] = IF @ = fid THEN 0 ELSE @]
       /\ flightState' = [flightState EXCEPT ![fid] =
                              IF BUG_GUARD_NO_WAKE THEN "pending" ELSE "failed"]
       /\ pc'          = [pc EXCEPT ![t] = "done_err"]
    /\ UNCHANGED <<lruOrder, nextFlight, cutPins, pinCount, pinnedResident, tKey, tFlight>>

\* 6. Coalesced waiter observes `Ready` (returning shared `Arc<V>`) or `Failed` (looping to retry).
WaiterObserve(t) ==
    /\ pc[t] = "waiter"
    /\ LET fid == tFlight[t] IN
       \/ /\ flightState[fid] = "ready"
          /\ pc'      = [pc      EXCEPT ![t] = "done_hit"]
          /\ tFlight' = [tFlight EXCEPT ![t] = 0]
          /\ UNCHANGED <<lruOrder, inflight, flightState, nextFlight,
                         cutPins, pinCount, pinnedResident, tKey>>
       \/ /\ flightState[fid] = "failed"
          /\ pc'      = [pc      EXCEPT ![t] = "idle"]
          /\ tKey'    = [tKey    EXCEPT ![t] = "NONE"]
          /\ tFlight' = [tFlight EXCEPT ![t] = 0]
          /\ UNCHANGED <<lruOrder, inflight, flightState, nextFlight,
                         cutPins, pinCount, pinnedResident>>

\* 7. Reset a finished caller thread to issue another operation.
ThreadReset(t) ==
    /\ pc[t] \in {"done_hit", "done_miss", "done_err"}
    /\ pc'      = [pc      EXCEPT ![t] = "idle"]
    /\ tKey'    = [tKey    EXCEPT ![t] = "NONE"]
    /\ tFlight' = [tFlight EXCEPT ![t] = 0]
    /\ UNCHANGED <<lruOrder, inflight, flightState, nextFlight,
                   cutPins, pinCount, pinnedResident>>

Next ==
    \/ \E c \in Cuts, k \in Keys : PinCut(c, k)
    \/ \E c \in Cuts : ReleaseCut(c)
    \/ ReclaimUnpinned
    \/ \E t \in Threads, k \in Keys : BeginGetOrCompute(t, k)
    \/ \E t \in Threads : LeaderPublishOk(t) \/ LeaderFailOrPanic(t) \/ WaiterObserve(t) \/ ThreadReset(t)

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

\* 1. Normative §5.2 Pin Safety: no cached entry pinned by >= 1 live Cut is ever
\*    evicted by bounded-LRU capacity overflow or `reclaim_unpinned()`.
PinSafety ==
    \A k \in pinnedResident : (pinCount[k] > 0) => (k \in CacheSet)

\* 2. Exact Cut-pin reference count consistency.
PinCountConsistent ==
    \A k \in Keys :
        pinCount[k] = Cardinality({c \in Cuts : k \in cutPins[c]})

\* 3. Singleflight exclusivity: at most one leader executes per flight and per active key.
SingleflightExclusivity ==
    /\ \A t1, t2 \in Threads :
           (pc[t1] = "leader" /\ pc[t2] = "leader" /\ tKey[t1] = tKey[t2]) => (t1 = t2)
    /\ \A k \in Keys :
           inflight[k] # 0 =>
               \E t \in Threads : pc[t] = "leader" /\ tKey[t] = k /\ tFlight[t] = inflight[k]

\* 4. Zero stranded waiters: no waiter is ever stuck waiting on a `"pending"` slot
\*    whose leader already exited or panicked.
NoStrandedWaiters ==
    \A t \in Threads :
        (pc[t] = "waiter" /\ flightState[tFlight[t]] = "pending") =>
            \E l \in Threads : pc[l] = "leader" /\ tFlight[l] = tFlight[t]

=============================================================================
