# ProtoArc 0.6 — Open Mask Algebras, Committed MaskTrees & Demand-Driven Hydration

**Status:** Draft specification for ProtoArc 0.6 (`feat/protoarc-06-mask-algebra`).
ProtoArc 0.5 ships and verifies the core Rust `MaskTree<A>` and Möbius-inversion `RegionMask`
Boolean algebra (`crates/protoarc-tree/src/mask_tree.rs`, `crates/protoarc-tree/tests/mask_tree_proof.rs`).
ProtoArc 0.6 promotes `MaskTree` into a first-class, schema-driven, open algebraic wire and
storage primitive (`proto/protoarc/mask_algebra.proto`) powering demand-driven hydration,
regional `Hold` projection, authorization ceilings, reactive watches, and three-level
(Path / Value / Version) disclosure accounting.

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

| Algebraic Class | Operations | Laws | Retractable? | Unlocked `MaskTree` Capabilities |
|---|---|---|---|---|
| **`CommutativeMonoid`** | `zero`, `combine(a, b)` | Associative, commutative, identity (`a ⊕ 0 = a`) | No | Order-independent folding over positive masks; lossy summaries (saturated counters, sketches) |
| **`JoinSemilattice`** | `bottom`, `join(a, b)` | + Idempotent (`a ⊔ a = a`) | No | Induced partial order (`a <= b ⇔ a ⊔ b = b`), safe duplicate application, subtree upper-bound summaries (`min`/`max`, security labels, Bloom `OR`, HyperLogLog) |
| **`Lattice`** | `bottom`, `top`, `join`, `meet` | + Absorption | No | Both union-like and intersection-like annotation merges |
| **`AbelianGroup`** | `zero`, `add`, `negate` | Commutative monoid + inverse (`a + (-a) = 0`) | **Yes** | Exact retraction (`subtract`), rolling windows, Differential Dataflow updates, schema-free Möbius `-1` exclusions |

### 3.1 Retractable vs. Monotone Domains

| Domain | Retractable? | Algebraic Class | Annotation |
|---|---|---|---|
| **Hydration demand** | Yes | `AbelianGroup` | `i64` or `ZSet<ReaderId>` |
| **Reactive watches / admission overlap** | Yes | `AbelianGroup` | `ZSet<WatchId>` / `ZSet<EditIndex>` |
| **Active authorization (`ReadCeiling`)** | Yes | `AbelianGroup` (pair) | `(grants, denies)`; effective = `support(grants) \ support(denies)` |
| **Outstanding regional Holds** | Yes | `AbelianGroup` | `ZSet<HoldId>` |
| **Rolling-window disclosure budget** | Yes | `AbelianGroup` | `AdditiveExposure { release_count, delivery_count, cumulative_cost, rdp_moments[] }` |
| **Permanent disclosure counts / budgets** | Append-only | `AbelianGroup` (never retracted) | Same `AdditiveExposure` — preserves exact Möbius exclusions |
| **Temporal watermarks (`first`/`last_disclosed`)** | No | `JoinSemilattice` | `MIN_U64` / `MAX_U64` |
| **Lossy sketches** | No | `JoinSemilattice` / `CommutativeMonoid` | HyperLogLog (`max` per register), Bloom (`OR`), saturated counter |

### 3.2 Handling Exclusions (`A \ B`) Across Group and Non-Group Algebras

- **`AbelianGroup` fields:** Direct Möbius scaling (`region.scale(w)`) puts `+w` on `patient` and `-w` on `patient.address` — exact, $O(|\text{mask}|)$, no schema required.
- **Non-group (`CommutativeMonoid`, `JoinSemilattice`, `Lattice`) fields:** No additive inverse exists (subtracting `42` from `max(a, 42)` cannot recover `a`). ProtoArc 0.6 uses two exact mechanics:
  1. **Finite message fields:** `RegionMask::expand_positive(&MessageDescriptor)` expands `patient \ patient.address` into the finite positive sibling field set `{patient.name, patient.age, ...}`.
  2. **Open collections (`map` / `repeated` with exclusions):** Store exclusion-guarded entries `(Mask, annotation)` in `MaskFieldSlot::guarded` (or split-on-write at touched keys) and combine matching entries via `combine`/`join` at query time.

---

## 4. Open Two-Tier Extensibility (`proto/protoarc/mask_algebra.proto`)

`proto/protoarc/mask_algebra.proto` extends `google.protobuf.FieldOptions` at field number `50402` (adjacent to `FieldSieveOptions sieve = 50401` in `proto/protoarc/path.proto`).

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

### 4.2 Tier 2 — Digest-Pinned Custom Computations & Consensus Safety

Any Skene may register a custom lattice via `CustomAlgebraSpec` (`combine_digest`, optional `negate_digest` / `meet_digest`, `identity_bytes`, optional `law_proof_digest`).

Three layers keep open combiners sound:
1. **Tier 1 built-ins are proved by construction.**
2. **Schema-driven property checks at registration:** Using `annotation_schema`'s `MessageDescriptor`, ProtoArc auto-generates boundary and random `(a, b, c)` triples (identity, `0`/`MIN`/`MAX`, equal ties, empty/populated collections) alongside Skene fixtures to check associativity, commutativity, identity, and idempotence.
3. **Canonical deterministic fold order:** `MaskTree` reduces slots in canonical `FieldPath`/key order in a fixed tree shape so even an untested associativity corner case in a custom combiner cannot cause `TreeHash` divergence across consensus validators.

---

## 5. Three Exposure Granularities (Path, Value, Version)

1. **Path (`MaskTree<A>` over `FieldPath`):** Authz `ReadCeiling`, hydration demand, epoch rate limits, and SDC quasi-identifier combination checks (`Q ⊆ support(disclosures[P] ∪ cand)`).
2. **Value (`(FieldPath, TreeHash)`):** Content-addressed novelty via `TreeHash` pruning — ship and bill only newly disclosed nodes/chunks.
3. **Version (`(Cut, FieldPath)` + `diff_mask(Cut₁, Cut₂)`):** Captures temporal facts (`discharged → admitted → discharged`) and blocks cross-cut differencing attacks over pure computations: when `|diff_mask(Cut₁, Cut₂) ∩ input_mask| < k`, the output difference is provably a function of fewer than `k` records and can be suppressed structurally without inspecting the query's internals.

---

## 6. Clean ProtoArc vs. Qune Boundary

- **ProtoArc 0.6 owns:** Path geometry, canonical `RegionMask` (+ dense `u64`/`u128` fast path), the 4 algebraic classes, `proto/protoarc/mask_algebra.proto`, `CommittedMaskTree`, `RegionMask::expand_positive`, canonical deterministic folding, `HydrationDemand` (`MaskTree<i64>` delta-hydrate + demand-zero dehydrate), mask-driven partial hydration/projection, and regional `Hold` closure projection.
- **Qune owns:** All policy and semantics — admission conflict rules (oneofs, list-removal `[i..∞)` shift ranges), mask-driven partial Thing unpacking during admission, `ReadCeiling` grant/deny resolution, `DisclosureLedger` / rolling windows / SDC rules, and taint/budgeted computation wrappers (`Tainted<T>`, `Budgeted<T>`).

### 6.1 Qune Admission Overlap & Mask-Driven Partial Unpacking (Prerequisite: Qune → ProtoArc 0.5.0)

Once Qune `main` upgrades from ProtoArc `0.4.3` to `0.5.0` (which already ships `RegionMask` and `MaskTree<ZSet<usize>>`), the exact same mask algebra closes two major bottlenecks in Qune admission:

1. **Linear-time conflict detection (replacing the $O(E^2)$ pairwise loop in `core/core/src/fold.rs`):**
   - **Intra-Diff overlap ($O(E)$):** Accumulate each edit's effect mask into a `RegionMask` (or `MaskTree<ZSet<usize>>` to identify the colliding edit index), checking intersection before adding the next edit. List removals at position `i` emit the half-open shift range `[i..∞)` (already supported by `RegionMask`), while map/page edits use exact key masks.
   - **Inter-Posit write-write conflict:** Intersect `write_mask(P₁).intersect(&write_mask(P₂))`.
   - **Rule read-write conflict:** Intersect `read_mask(rule).intersect(&write_mask(other_posit))` to catch disjoint-field writes that invalidate a rule's read set.
2. **Mask-driven partial Thing unpacking (eliminating whole-Thing unpack/repack in `core/compose/src/manifold.rs`):**
   - Today, admission unpacks every Thing touched by a Diff in full and repacks it for rules (~20 ms per quiet epoch; ~100 MiB/epoch when guest RAM lives in the ProtoArc tree).
   - Computing `unpack_mask = diff_write_mask.union(&rule_read_masks)` tells ProtoArc's selective hydration & projection exactly which subtrees to unpack — so a page-table rule hydrates and sees only the few pages it walks, never all of RAM.

---

## 7. Milestones & Verification Gates

1. **0.6.0 — `CommittedMaskTree` & Dense `u64`/`u128` Fast Path:** Protobuf codegen + `ProtoArc` round-trip (`TreeHash` parity) + dense bitmask fast path verified against all 5 suites in `mask_tree_proof.rs`.
2. **0.6.1 — Open 4-Class Engine:** `JoinSemilattice` / `Lattice`, Tier 1 product dispatch, `expand_positive` + guarded collection slots, Tier 2 `CustomAlgebraSpec` + schema-driven law checker + canonical fold-order consensus tests.
3. **0.6.2 — `HydrationDemand`, Regional Holds & Qune Admission/Partial-Unpack Integration:** Delta-hydration + demand-zero dehydration, regional `Hold` closure projection + TLC model update; Qune `0.5.0` upgrade + linear-time intra-Diff / inter-Posit / rule read-write conflict checks (`[i..∞)` list-shift ranges), mask-driven partial Thing unpacking (`write_mask ∪ rule_read_masks`), `ReadCeiling`, and `DisclosureLedger` wiring.
