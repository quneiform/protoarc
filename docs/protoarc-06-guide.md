# ProtoArc 0.6 Developer Guide

ProtoArc 0.6 builds on 0.5's verified Rust `MaskTree<A>` and Möbius-inversion `RegionMask` engine (`crates/protoarc-tree/src/mask_tree.rs`) to turn regions of the Protobuf address space into first-class, content-addressed, schema-extensible algebraic indexes.

See [docs/protoarc-06-mask-algebra.md](protoarc-06-mask-algebra.md) for the specification and [proto/protoarc/mask_algebra.proto](../proto/protoarc/mask_algebra.proto) for the edition 2023 wire schema.

---

## 1. Mental Model: One Structural Tree for Geometry, Demand, Authority, and Exposure

A Protobuf value is a tree addressed by `FieldPath` steps (field numbers, repeated indices, coalesced index ranges `[lo..hi)`, map keys, and recursive child messages). Instead of maintaining separate tries for watches, conflicts, cache residency, authorization ceilings, and disclosure history, ProtoArc 0.6 uses two layered primitives:

1. **RegionMask (`MaskTree<i32>`).** A canonical Boolean set of paths encoded via Möbius inversion (+1 include, -1 exclude, +1 re-include). Every equivalent region has one unique normal form, supporting exact `union`, `intersect`, `difference`, `symmetric_difference`, `complement`, `is_subset`, `is_disjoint`, and `contains`.
2. **MaskTree and CommittedMaskTree.** Maps any region to an algebraic annotation `A` whose parent weights propagate logically to all descendants without enumerating them — and serializes as a structurally shared, tree-hash-committed ProtoArc.

---

## 2. Picking the Right Algebraic Class

ProtoArc fixes four algebraic classes while keeping the concrete annotation types and pure functions open:

| If your domain needs... | Use class | Retractable? | Möbius -1 exclusions? | Typical examples |
|---|---|---|---|---|
| Undo, expiry, sliding windows, or differential updates | AbelianGroup | Yes (`subtract`) | Yes (exact, schema-free) | `HydrationDemand` (`i64`), `WatchSet` (`ZSet<WatchId>`), admission overlap (`ZSet<EditIdx>`), active `ReadCeiling` grants/denies, regional holds, rolling-window disclosure budgets, Rényi DP moment vectors |
| Monotone watermarks, labels, or sketches | JoinSemilattice | No | Via `expand_positive_region` or `GuardedMaskTree` | `first_disclosed` (`MIN_U64`), `last_disclosed` (`MAX_U64`), security labels (Public < Internal < PHI), `SET_UNION`, `BITSET_OR`, Bloom filters, HyperLogLog |
| Upper and lower annotation bounds | Lattice | No | Via `expand_positive_region` or `GuardedMaskTree` | Combining classification ceilings ($\sqcap$) and floors ($\sqcup$) |
| Order-independent lossy accumulation | CommutativeMonoid | No | Via `expand_positive_region` or `GuardedMaskTree` | Saturated counters (`CappedAddU64`), Count-Min Sketch, t-digest |

> Rule of thumb: keep additive counters and budgets (`release_count`, `cumulative_cost`, RDP moments) in AbelianGroup even for permanent append-only ledgers — you never have to call `subtract`, and keeping them a group gives you exact schema-free Möbius exclusions (`patient \ patient.address`) automatically.

---

## 3. Authoring Open Algebras in Protobuf Schemas

### Tier 1 — Declarative Product Algebras (Recommended, Native Speed)

A product of algebras is automatically an algebra applied field-by-field. Annotate each field of an ordinary edition 2023 Protobuf message with `[(protoarc.algebra).builtin = ...]` (extension 50402, adjacent to `FieldSieveOptions sieve = 50401`):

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

ProtoArc's descriptor dispatcher (`ProductAlgebraEngine` via `extract_message_algebra_plan`) splits fields 1–3 onto the AbelianGroup fast path (Möbius -1 exclusions and optional rolling-window retraction) and fields 4–6 onto the JoinSemilattice path (`protoarc_wire::expand_positive_region` for finite message fields, `GuardedMaskTree` for open map/list exclusions).

### Tier 2 — Custom Digest-Pinned Computations

When you need a domain-specific lattice (such as HyperLogLog register-wise max or a custom security DAG), attach a `CustomAlgebraSpec` referencing a digest-pinned pure computation:

```protobuf
message HllExposure {
  bytes registers = 1 [(protoarc.algebra).custom = {
    algebra_class: JOIN_SEMILATTICE,
    combine_digest: "sha256:...", // pure fn(a, b) -> a join b
    identity_bytes: ""            // defaults to empty message bytes
  }];
}
```

Safety guarantees for custom combiners:
1. **Registration law check:** ProtoArc uses the annotation schema's `MessageDescriptor` to generate boundary and random `(a, b, c)` triples (identity, 0/MIN/MAX, equal ties, empty and populated collections) plus caller fixtures (`verify_algebra_laws`) to reject non-associative, non-commutative, or non-idempotent combiners at registration.
2. **Consensus determinism:** At runtime, `fold_canonical` reduces slots in canonical field-path and key order in a fixed tree shape, guaranteeing bit-identical tree-hash commitments across validators even if an untested edge case breaks associativity. High-assurance applications may additionally attach a formal `law_proof_digest`.

---

## 4. Recipes for Common Subsystems

### 4.1 Using RegionMask and MaskTree

```rust
use protoarc::{FieldPath, MaskIndexRange, MaskTree, RegionMask, ZSet};

// 1. Canonical Boolean regions with exclusions (patient \ patient.address)
let patient = RegionMask::from_path(&FieldPath::fields(&[1]));
let address = RegionMask::from_path(&FieldPath::fields(&[1, 4]));
let released = patient.difference(&address);

assert!(released.contains(&FieldPath::fields(&[1, 2])));  // patient.name -> included
assert!(!released.contains(&FieldPath::fields(&[1, 4]))); // patient.address -> excluded

// 2. Active authorization ceiling (grants \ denies)
let authorized = released.intersect(&read_ceiling);
let step_up_needed = released.difference(&read_ceiling);

// 3. Linear-time admission overlap with list-removal shift ranges [2..inf)
let mut write_set: MaskTree<ZSet<usize>> = MaskTree::new();
write_set.insert_index_range(
    &FieldPath::default(),
    3,
    MaskIndexRange { start: 2, end: None },
    ZSet::singleton(edit_idx, 1),
);
```

### 4.2 Demand-Driven Hydration and Regional Holds

- **Open reader over `req_mask`:**
  1. `let to_fetch = demand.register(&req_mask);` (computes `req_mask \ demand.active_region()` and increments refcounts on `req_mask`).
  2. Hydrate only `to_fetch` from the `StorageProvider` via `hydrate_region` (zero redundant store reads for already-hot subtrees).
- **Drop reader:**
  1. `let newly_cold = demand.release(&req_mask);` (decrements refcounts and returns strictly the sub-region whose demand just reached zero).
  2. Dehydrate or evict strictly `newly_cold` back to cold references via `dehydrate_region`.
- **Regional hold:** Project a hold on `(Cut, RegionMask)` via `project_regional_hold` so storage retention keeps the ancestor spine and held subtrees intact while reclaiming excluded sibling subtrees.

### 4.3 Three-Level Exposure Accounting and Cross-Cut Differencing

Combine all three granularities for sound Statistical Disclosure Control (SDC) over digest-pinned pure computations `q(state_under_mask)`:

1. **Path (`ExposureTracker` over `DisclosureStats`):** Enforce epoch rate limits and quasi-identifier combination rules (`forbidden_combo.is_subset(&support(disclosures[P]).union(&candidate))`).
2. **Value (`novel_region_for_value`):** Prune subtrees whose tree hash is already in `seen_hashes[P]` to bill and transmit only newly disclosed chunks.
3. **Version (`diff_region_between_cuts` and `check_cross_cut_differencing`):** Before releasing `q` at `Cut₂` to a disclosure plane `P` that previously observed `Cut₁`, compute `delta = diff_mask(Cut₁, Cut₂).intersect(&input_mask)`:
   - If `delta` is empty: `q(Cut₂) == q(Cut₁)` is provably identical (memoize).
   - If `|delta| < k_anonymity`: `q(Cut₂) - q(Cut₁)` is provably a function of fewer than $k$ records — suppress the release to block cross-cut differencing attacks.

### 4.4 Linear-Time Write-Admission Overlap and Partial Unpacking

Host state machines validating edit batches over ProtoArc records can use the same mask algebra directly:
- **Intra-diff overlap in O(E):** Replace quadratic pairwise edit loops by accumulating each edit's effect mask into a `RegionMask` or `MaskTree<ZSet<usize>>` (emitting `[i..∞)` for list removals).
- **Write-write and rule read-write conflicts:** Check `write_mask(tx_1).intersect(&write_mask(tx_2))` and `read_mask(rule).intersect(&write_mask(other_tx))`.
- **Mask-driven partial unpacking:** Compute `unpack_mask = diff_write_mask.union(&rule_read_masks)` and hydrate/project only `unpack_mask` instead of unpacking every touched record in full — keeping large cold payloads (such as guest RAM pages) untouched unless read by a rule or mutated by the diff.
