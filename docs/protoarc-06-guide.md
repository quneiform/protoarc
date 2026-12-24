# ProtoArc 0.6 Developer Guide

ProtoArc 0.6 builds on `v0.5.1`'s verified Rust `MaskTree<A>` and Möbius-inversion `RegionMask`
engine (`crates/protoarc-tree/src/mask_tree.rs`) to turn **regions of the Protobuf address space**
into first-class, content-addressed, schema-extensible algebraic indexes.

> **Status:** Draft guide for the `0.6` track (`feat/protoarc-06-mask-algebra`). See
> [`docs/protoarc-06-mask-algebra.md`](protoarc-06-mask-algebra.md) for the normative specification
> and [`proto/protoarc/mask_algebra.proto`](../proto/protoarc/mask_algebra.proto) for the draft
> `edition = "2023"` wire schema.

---

## 1. Mental Model: One Structural Tree for Geometry, Demand, Authority & Exposure

A Protobuf value is a tree addressed by `FieldPath` steps (field numbers, repeated indices,
coalesced index ranges `[lo..hi)`, map keys, and recursive child messages). Instead of maintaining
separate tries for watches, conflicts, cache residency, authorization ceilings, and disclosure
history, ProtoArc 0.6 uses two layered primitives:

1. **`RegionMask` (`MaskTree<i8>`):** A canonical Boolean set of paths encoded via Möbius
   inversion (`+1` include, `-1` exclude, `+1` re-include). Every equivalent region has one unique
   normal form, supporting exact `union`, `intersect`, `difference`, `symmetric_difference`,
   `complement`, `is_subset`, `is_disjoint`, and `contains`.
2. **`MaskTree<A>` & `CommittedMaskTree`:** Maps any region to an algebraic annotation `A` whose
   parent weights propagate logically to all descendants without enumerating them — and serializes
   as a structurally shared, `TreeHash`-committed `ProtoArc`.

---

## 2. Picking the Right Algebraic Class

ProtoArc fixes **four algebraic classes** while keeping the concrete annotation types and pure
functions open:

| If your domain needs... | Use Class | Retractable? | Möbius `-1` Exclusions? | Typical Examples |
|---|---|---|---|---|
| **Undo / expiry / sliding windows / DD** | **`AbelianGroup`** | **Yes** (`subtract`) | **Yes** (exact, schema-free) | `HydrationDemand` (`i64`), `WatchSet` (`ZSet<WatchId>`), admission overlap (`ZSet<EditIdx>`), active `ReadCeiling` grants/denies, regional `Hold`s, rolling-window disclosure budgets, Rényi DP moment vectors |
| **Monotone watermarks, labels, or sketches** | **`JoinSemilattice`** | No | Via `expand_positive(&desc)` or guarded slots | `first_disclosed` (`MIN_U64`), `last_disclosed` (`MAX_U64`), security labels (`Public < Internal < PHI`), `SET_UNION`, `BITSET_OR`, Bloom filters, HyperLogLog |
| **Upper + lower annotation bounds** | **`Lattice`** | No | Via `expand_positive(&desc)` or guarded slots | Combining classification ceilings ($\sqcap$) and floors ($\sqcup$) |
| **Order-independent lossy accumulation** | **`CommutativeMonoid`** | No | Via `expand_positive(&desc)` or guarded slots | Saturated counters (`min(a + b, K)`), Count-Min Sketch, t-digest |

> **Rule of thumb:** Keep additive counters and budgets (`release_count`, `cumulative_cost`, RDP
> moments) in `AbelianGroup` **even for permanent append-only ledgers** — you never have to call
> `subtract`, and keeping them a group gives you exact schema-free Möbius exclusions
> (`patient \ patient.address`) for free.

---

## 3. Authoring Open Algebras in `.proto`

### Tier 1 — Declarative Product Algebras (Recommended, Native Speed)

A product of algebras is automatically an algebra applied field-by-field. Annotate each field of an
ordinary `edition = "2023"` Protobuf message with `[(protoarc.algebra).builtin = ...]` (extension
`50402`, adjacent to `FieldSieveOptions sieve = 50401`):

```protobuf
edition = "2023";
package example.disclosure;

import "protoarc/mask_algebra.proto";

message DisclosureStats {
  int64  release_count    = 1 [(protoarc.algebra).builtin = ADD_I64];    // AbelianGroup
  int64  delivery_count   = 2 [(protoarc.algebra).builtin = ADD_I64];    // AbelianGroup
  int64  cumulative_cost  = 3 [(protoarc.algebra).builtin = ADD_I64];    // AbelianGroup
  uint64 first_disclosed  = 4 [(protoarc.algebra).builtin = MIN_U64];    // JoinSemilattice
  uint64 last_disclosed   = 5 [(protoarc.algebra).builtin = MAX_U64];    // JoinSemilattice
  repeated bytes planes   = 6 [(protoarc.algebra).builtin = SET_UNION];  // JoinSemilattice
}
```

ProtoArc's descriptor dispatcher splits fields `1–3` onto the `AbelianGroup` fast path (Möbius `-1`
exclusions + optional rolling-window retraction) and fields `4–6` onto the `JoinSemilattice` path
(`RegionMask::expand_positive(&MessageDescriptor)` for finite message fields, guarded collection
slots for open map/list exclusions).

### Tier 2 — Custom Digest-Pinned Computations

When you need a domain-specific lattice (such as HyperLogLog register-wise `max` or a custom
security DAG), attach a `CustomAlgebraSpec` referencing a digest-pinned pure computation:

```protobuf
message HllExposure {
  bytes registers = 1 [(protoarc.algebra).custom = {
    algebra_class: JOIN_SEMILATTICE,
    combine_digest: "sha256:...", // pure fn(a, b) -> a join b
    identity_bytes: ""            // defaults to empty message bytes
  }];
}
```

**Safety guarantees for custom combiners:**
1. **Registration law check:** ProtoArc uses `annotation_schema`'s `MessageDescriptor` to generate
   boundary and random `(a, b, c)` triples (identity, `0`/`MIN`/`MAX`, equal ties, empty/populated
   collections) plus Skene-supplied fixtures to reject non-associative, non-commutative, or
   non-idempotent combiners at registration.
2. **Consensus determinism:** At runtime, `MaskTree` folds slots in **canonical deterministic
   order** (canonical `FieldPath`/key order, fixed reduction shape), guaranteeing bit-identical
   `TreeHash` commitments across validators even if an untested edge case breaks associativity.
   High-assurance Skenes may additionally attach a formal `law_proof_digest`.

---

## 4. Recipes for Common Subsystems

### 4.1 Using `RegionMask` & `MaskTree` Today (Available in `v0.5.1`)

```rust
use protoarc_tree::{FieldPath, IndexRange, MaskTree, RegionMask, ZSet};

// 1. Canonical Boolean regions with exclusions (`patient \ patient.address`)
let patient = RegionMask::from_path(&FieldPath::fields(&[1]));
let address = RegionMask::from_path(&FieldPath::fields(&[1, 4]));
let released = patient.difference(&address);

assert!(released.contains(&FieldPath::fields(&[1, 2])));  // patient.name -> included
assert!(!released.contains(&FieldPath::fields(&[1, 4]))); // patient.address -> excluded

// 2. Active authorization ceiling (`grants \ denies`)
let authorized = released.intersect(&read_ceiling);
let step_up_needed = released.difference(&read_ceiling);

// 3. Linear-time admission overlap with list-removal shift ranges `[2..inf)`
let mut write_set: MaskTree<ZSet<usize>> = MaskTree::new();
write_set.insert_index_range(
    &FieldPath::empty(),
    3,
    IndexRange { start: 2, end: None },
    ZSet::singleton(edit_idx, 1),
);
```

### 4.2 Demand-Driven Hydration & Regional Holds (`0.6.2`)

- **Open reader over `req_mask`:**
  1. `let to_fetch = req_mask.difference(&demand.support());`
  2. Hydrate **only `to_fetch`** from `StorageProvider` (zero redundant store reads for already-hot
     subtrees).
  3. `demand.add(&req_mask.scale(1));`
- **Drop reader:**
  1. `let prev = demand.support();`
  2. `demand.subtract(&req_mask.scale(1));`
  3. `let newly_cold = prev.difference(&demand.support());` — dehydrate/evict strictly `newly_cold`
     back to `NodeRef::Cold(TreeHash)`.
- **Regional `Hold`:** Acquire a `Hold` on `(Cut, RegionMask)` rather than an entire root
  `TreeHash`; `StorageProvider` retains the reachable block closure projected by
  `support(holds_at_cut)`.

### 4.3 Three-Level Exposure Accounting & Cross-Cut Differencing (`0.6.2`)

Combine all three granularities for sound Statistical Disclosure Control (SDC) over digest-pinned
pure computations `q(state_under_mask)`:

1. **Path (`MaskTree<DisclosureStats>`):** Enforce epoch rate limits and quasi-identifier
   combination rules (`forbidden_combo.is_subset(&support(disclosures[P]).union(&candidate))`).
2. **Value (`(FieldPath, TreeHash)`):** Prune subtrees whose `TreeHash` is already in
   `seen_hashes[P]` to bill and transmit only newly disclosed chunks.
3. **Version (`(Cut, FieldPath)`):** Before releasing `q` at `Cut₂` to a Plane `P` that previously
   observed `Cut₁`, compute `delta = diff_mask(Cut₁, Cut₂).intersect(&input_mask)`:
   - If `delta` is empty: `q(Cut₂) == q(Cut₁)` is provably identical (memoize).
   - If `|delta| < k_anonymity`: `q(Cut₂) - q(Cut₁)` is provably a function of fewer than `k`
     records — suppress the release to block cross-cut differencing attacks.

Pair this in Qune with an un-unwrappable pipeline wrapper (`Tainted<T> = { value (private), touched: RegionMask }`) whose `and_then` automatically unions `touched` at every step until the Plane release gate checks `ReadCeiling` and records the disclosure.

### 4.4 Qune Admission Overlap & Mask-Driven Partial Unpacking (`0.6.2`)

Once Qune `main` upgrades from ProtoArc `0.4.3` to `0.5.1+`:
- **Intra-Diff overlap ($O(E)$):** Replace the $O(E^2)$ pairwise edit loop by accumulating each
  edit's effect mask into a `RegionMask` / `MaskTree<ZSet<usize>>` (emitting `[i..∞)` for list
  removals).
- **Inter-Posit & rule conflicts:** Check `write_mask(P₁).intersect(&write_mask(P₂))` and
  `read_mask(rule).intersect(&write_mask(other_posit))`.
- **Mask-driven partial Thing unpacking:** Compute `unpack_mask = diff_write_mask.union(&rule_read_masks)`
  and hydrate/project only `unpack_mask` instead of unpacking every touched Thing in full — keeping
  large in-tree payloads (such as guest RAM pages) cold unless touched by the Diff or a rule.
