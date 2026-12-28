# ProtoArc 0.6 — Open Mask Algebras, Committed MaskTrees, and Demand-Driven Hydration

Status: Shipped in ProtoArc 0.6 (`crates/protoarc-tree/src/mask_tree.rs`, `crates/protoarc-tree/src/hydration.rs`, `crates/protoarc-tree/src/exposure.rs`, `crates/protoarc-wire/src/mask_algebra.rs`, and `proto/protoarc/mask_algebra.proto`).

ProtoArc 0.5 introduced the core Rust `MaskTree<A>` and Möbius-inversion `RegionMask` Boolean algebra (`crates/protoarc-tree/tests/mask_tree_proof.rs`). ProtoArc 0.6 promotes mask trees into a first-class, schema-driven, open algebraic wire and storage primitive (`CommittedMaskTree`) powering demand-driven hydration, regional hold projection, authorization ceilings, reactive watches, and three-level (path, value, and version) disclosure accounting.

---

## 1. Core Thesis

Every access pattern, mutation, authorization boundary, cache demand, retention hold, and
disclosure event describes a **region of the Protobuf address space** (a `Mask`). One
structural primitive — `MaskTree<A>` — indexes both the state of information and the history
of its demand, authority, and exposure.

Because a `MaskTree` can itself be stored as a `ProtoArc` (`protoarc.CommittedMaskTree`), any
authorization ceiling, reactive dependency graph, hydration plan, or disclosure ledger inherits
structural sharing, incremental updates, deterministic `TreeHash` commitments, and selective
disclosure automatically.

---

## 2. What Ships in 0.5 vs. 0.6

| Capability | 0.5 (Shipped) | 0.6 (This Spec) |
|---|---|---|
| Core Rust `MaskTree<A>` (`MaskAnnotation` + `MaskGroup`) | `crates/protoarc-tree/src/mask_tree.rs` | Extended with `JoinSemilattice` & `Lattice` classes |
| Canonical Möbius `RegionMask` Boolean lattice | Exhaustively proved in `tests/mask_tree_proof.rs` | + Dense `u64`/`u128` `FieldSlot` fast-path bitmask for shallow messages |
| `WatchSet` over `MaskTree<ZSet<WatchId>>` | Shipped (`0 FN / 0 FP` oracle) | Unchanged (gains dense bitmask fast path) |
| Proto wire format & committed `ProtoArc` `MaskTree` | In-memory Rust only | `proto/protoarc/mask_algebra.proto` (`CommittedMaskTree`) |
| Open user-defined lattice / monoid ops | Closed to Rust compile-time types | Two-tier open system: Proto field-option products + digest-pinned pure computations |
| Exclusions (`A \ B`) on non-group lattices | `MaskGroup` only | Descriptor positive-expansion (message fields) + guarded collection slots |
| `HydrationDemand` & regional `Hold` projection | Imperative `hydrate_path_with` + root `TreeHash` Holds | Structural delta-hydration (`req \ support(demand)`) & demand-zero eviction |
| Three-level exposure (Path / Value `TreeHash` / Version `Cut`) | Primitives exist separately | Unified query & cross-cut differencing API (`diff_mask(Cut₁, Cut₂) ∩ req_mask`) |

---

## 3. The Four Fixed Algebraic Classes

ProtoArc fixes only **four algebraic classes** so the tree engine remains small while the set
of concrete annotation types and operations remains completely open:

| Algebraic class | Operations | Laws | Retractable? | Unlocked MaskTree capabilities |
|---|---|---|---|---|
| CommutativeMonoid | `zero`, `combine(a, b)` | Associative, commutative, identity ($a \oplus 0 = a$) | No | Order-independent folding over positive masks; lossy summaries (saturated counters, sketches) |
| JoinSemilattice | `bottom`, `join(a, b)` | Plus idempotent ($a \sqcup a = a$) | No | Induced partial order ($a \le b \iff a \sqcup b = b$), safe duplicate application, subtree upper-bound summaries (min/max, security labels, Bloom OR, HyperLogLog) |
| Lattice | `bottom`, `top`, `join`, `meet` | Plus absorption | No | Both union-like and intersection-like annotation merges |
| AbelianGroup | `zero`, `add`, `negate` | Commutative monoid + inverse ($a + (-a) = 0$) | Yes | Exact retraction (`subtract`), rolling windows, Differential Dataflow updates, schema-free Möbius -1 exclusions |

### 3.1 Retractable vs. Monotone Domains

| Domain | Retractable? | Algebraic class | Annotation |
|---|---|---|---|
| Hydration demand | Yes | AbelianGroup | `i64` or `ZSet<ReaderId>` |
| Reactive watches and admission overlap | Yes | AbelianGroup | `ZSet<WatchId>` / `ZSet<EditIndex>` |
| Active authorization (`ReadCeiling`) | Yes | AbelianGroup (pair) | `(grants, denies)`; effective = `support(grants) \ support(denies)` |
| Outstanding regional holds | Yes | AbelianGroup | `ZSet<HoldId>` |
| Rolling-window disclosure budget | Yes | AbelianGroup | `AdditiveExposure { release_count, delivery_count, cumulative_cost, rdp_moments[] }` |
| Permanent disclosure counts and budgets | Append-only | AbelianGroup (never retracted) | Same `AdditiveExposure` — preserves exact Möbius exclusions |
| Temporal watermarks (first/last disclosed) | No | JoinSemilattice | `MIN_U64` / `MAX_U64` |
| Lossy sketches | No | JoinSemilattice / CommutativeMonoid | HyperLogLog (max per register), Bloom (OR), saturated counter |

### 3.2 Handling Exclusions Across Group and Non-Group Algebras

- **AbelianGroup fields:** Direct Möbius scaling (`add_region` / `retract_region`) puts $+w$ on `patient` and $-w$ on `patient.address` — exact, $O(|mask|)$, no schema required.
- **Non-group (CommutativeMonoid, JoinSemilattice, Lattice) fields:** No additive inverse exists (subtracting 42 from $\max(a, 42)$ cannot recover $a$). ProtoArc uses two exact mechanics:
  1. **Finite message fields:** `protoarc_wire::expand_positive_region` expands `patient \ patient.address` into the finite positive sibling field set `{patient.name, patient.age, ...}`.
  2. **Open collections (map or repeated with exclusions):** Store exclusion-guarded entries `(RegionMask, annotation)` in `GuardedMaskTree` (or split-on-write at touched keys) and combine matching entries via `combine`/`join` at query time.

---

## 4. Open Two-Tier Extensibility

[proto/protoarc/mask_algebra.proto](../proto/protoarc/mask_algebra.proto) extends `google.protobuf.FieldOptions` at field number 50402 (adjacent to `FieldSieveOptions sieve = 50401` in [proto/protoarc/path.proto](../proto/protoarc/path.proto)).

### 4.1 Tier 1 — Declarative Product Algebras (Native Rust Speed)

A product of algebras is automatically an algebra applied field-by-field:

```protobuf
message DisclosureStats {
  int64  release_count    = 1 [(protoarc.algebra).builtin = ADD_I64];    // AbelianGroup
  int64  delivery_count   = 2 [(protoarc.algebra).builtin = ADD_I64];    // AbelianGroup
  int64  cumulative_cost  = 3 [(protoarc.algebra).builtin = ADD_I64];    // AbelianGroup
  uint64 first_disclosed  = 4 [(protoarc.algebra).builtin = MIN_U64];    // JoinSemilattice
  uint64 last_disclosed   = 5 [(protoarc.algebra).builtin = MAX_U64];    // JoinSemilattice
  repeated bytes planes   = 6 [(protoarc.algebra).builtin = SET_UNION];  // JoinSemilattice
}
```

### 4.2 Tier 2 — Digest-Pinned Custom Computations and Consensus Safety

Applications may register a custom lattice via `CustomAlgebraSpec` (`combine_digest`, optional `negate_digest` / `meet_digest`, `identity_bytes`, optional `law_proof_digest`).

Three layers keep open combiners sound:
1. Tier 1 built-ins are proved by construction.
2. **Schema-driven property checks at registration:** Using the annotation schema's `MessageDescriptor`, ProtoArc auto-generates boundary and random `(a, b, c)` triples (identity, 0/MIN/MAX, equal ties, empty and populated collections) alongside caller fixtures to check associativity, commutativity, identity, and idempotence (`verify_algebra_laws`).
3. **Canonical deterministic fold order:** `fold_canonical` reduces slots in canonical field-path and key order in a fixed tree shape so even an untested associativity corner case in a custom combiner cannot cause tree-hash divergence across consensus validators.

---

## 5. Three Exposure Granularities (Path, Value, Version)

1. **Path (`MaskTree<A>` over field paths):** Authorization read ceilings, hydration demand, epoch rate limits, and statistical disclosure control (SDC) quasi-identifier combination checks ($Q \subseteq \mathrm{support}(\mathrm{disclosures}[P] \cup \mathrm{cand})$).
2. **Value (`(FieldPath, TreeHash)`):** Content-addressed novelty via tree-hash pruning (`novel_region_for_value`) — ship and bill only newly disclosed nodes or chunks.
3. **Version (`(Cut, FieldPath)` and cross-cut differencing):** Captures temporal facts (`discharged -> admitted -> discharged`) and blocks cross-cut differencing attacks over pure computations (`check_cross_cut_differencing`): when $|\mathrm{diff\_mask}(\mathrm{Cut}_1, \mathrm{Cut}_2) \cap \mathrm{input\_mask}| < k$, the output difference is provably a function of fewer than $k$ records and can be suppressed structurally without inspecting the query's internals.

---

## 6. Library vs. Host Application Boundary

- **ProtoArc owns:** Path geometry, canonical `RegionMask` (with dense 128-bit fast path for shallow fields), the four algebraic classes, `proto/protoarc/mask_algebra.proto`, `CommittedMaskTree`, `expand_positive_region`, `GuardedMaskTree`, canonical deterministic folding, `HydrationDemand` (delta-hydrate and demand-zero dehydrate), mask-driven partial hydration and projection, and regional hold closure projection.
- **Host applications own:** Domain policy and semantics — write-admission conflict rules (such as oneof collisions and list-removal `[i..∞)` shift ranges), mask-driven partial record unpacking (`unpack_mask = write_mask ∪ rule_read_masks`), authorization grant/deny resolution, disclosure ledgers, rolling windows, SDC rules, and taint or budget wrappers.

### 6.1 Linear-Time Admission Overlap and Partial Unpacking Pattern

Host state machines that validate batches of edits and rules over large ProtoArc records can use `RegionMask` and `MaskTree<ZSet<usize>>` to avoid quadratic pairwise edit checks and full-record unpacking:

1. **Linear-time conflict detection:**
   - **Intra-diff overlap in O(E):** Accumulate each edit's effect mask into a `RegionMask` or `MaskTree<ZSet<usize>>` (emitting half-open shift ranges `[i..∞)` for repeated-list removals and exact key masks for map/page edits), checking intersection before inserting the next edit.
   - **Write-write and read-write conflicts:** Intersect `write_mask(tx_1).intersect(&write_mask(tx_2))` and `read_mask(rule).intersect(&write_mask(tx))` to detect overlapping mutations or invalidated rule reads.
2. **Mask-driven partial unpacking:**
   - Compute `unpack_mask = diff_write_mask.union(&rule_read_masks)` and pass it to selective hydration and projection so large cold payloads (such as paged guest RAM or document attachments) remain cold unless touched by the diff or a rule.

---

## 7. Shipped Releases in 0.6

1. **0.6.0 — CommittedMaskTree, dense 128-bit fast path, open 4-class engine, HydrationDemand, regional holds, and exposure accounting:** Protobuf wire round-trip with tree-hash parity (`proto/protoarc/mask_algebra.proto`), dense 128-bit shallow-field fast path verified against all five oracle suites in `crates/protoarc-tree/tests/mask_tree_proof.rs`, `JoinSemilattice`, `Lattice`, Tier 1 `ProductAlgebraEngine`, `expand_positive_region`, `GuardedMaskTree`, Tier 2 `CustomAlgebraRegistry` + `verify_algebra_laws` + `fold_canonical`, delta-hydration and demand-zero dehydration (`HydrationDemand`), `project_regional_hold`, `ExposureTracker`, `novel_region_for_value`, and `check_cross_cut_differencing`.
2. **0.6.1 — Dynamic multi-algorithm HashDemand and algorithm-generic hydration:** Per-region `HashDemand` (`materialize_alg_region`, `evict_alg_region`), per-node cached algorithm eviction, and algorithm-generic `hydrate_region_with` / `project_regional_hold_with`.
3. **0.6.2 — Zero-heap mmapped PASG v2 index and 4 KiB slab-pack isolation:** `PROT_READ` mmapped `global.idx` and Linux 4 KiB large-chunk slab isolation in `MmapProtectedSlab`.
