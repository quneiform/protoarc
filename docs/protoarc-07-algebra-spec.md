# ProtoArc 0.7 — Formal Specification of the Mask & Functor Algebra

**Status:** Normative formal specification for ProtoArc 0.7 (`crates/protoarc-tree/src/mask_tree.rs`, `crates/protoarc-tree/src/functor.rs`, `crates/protoarc-tree/src/region_hash.rs`, `proto/protoarc/path.proto`, `proto/protoarc/mask_algebra.proto`).
**Executable Oracles:** `crates/protoarc-tree/tests/mask_tree_proof.rs` (exhaustive small poset + 10,000-case `RegionMask` Boolean algebra oracle + 5,000-case `MaskGroup` / restriction oracle + 3,000-case `ByteRange` poset & `FunctorDemand` oracle), `crates/protoarc-tree/tests/protoarc_07_byte_range_and_functor.rs`, and `crates/protoarc-tree/tests/region_hash_and_singleflight_memo.rs`.

---

## 1. Address-Space Poset $\mathcal{P}$

ProtoArc indexes values, demand, conflicts, derivations, and disclosure over a single graded three-level product poset $\mathcal{P}$ representing the Protobuf address space down to individual bytes:

1. **Field-path skeleton:** a finite sequence of field numbers $(f_1, \dots, f_k)$ ($f_i \in \mathbb{Z}_{\ge 1}$), where the empty sequence $\varepsilon$ is the root message.
2. **Collection subscript** (at each step $f_i$):
   $$\text{Sub} ::= \bot \;\mid\; \text{Wildcard} \;\mid\; \text{Key}(k) \;\mid\; \text{Index}(i) \;\mid\; \text{Range}[lo, hi)$$
   where $k \in \text{MapKey}$ (`bool`, `int64`, `uint64`, `string`), $i \in \mathbb{N}$, and $\text{Range}[lo, hi)$ ($lo \in \mathbb{N}$, $hi \in \mathbb{N} \cup \{\infty\}$, $lo < hi$) denotes a half-open index interval (with $\text{Index}(i) \equiv \text{Range}[i, i+1)$ and $\text{Wildcard}$ covering all indices/keys of that field).
3. **Terminal byte interval** (optional, field 13 on `protoarc.FieldPathElement` outside `oneof subscript`):
   $$\text{ByteInterval} ::= \text{Whole} \;\mid\; [a, b) \;\mid\; [a, \infty) \qquad (a \in \mathbb{N},\; b \in \mathbb{N},\; a < b)$$
   `Whole` is equivalent to $[0, \infty)$ for a `bytes`/`string` leaf. Because `byte_range` is orthogonal to `oneof subscript`, byte intervals compose freely with direct fields (`#3[bytes 64..128]`), map keys (`#1[42u][bytes 64..128]`), list indices/ranges, and wildcards (`#1[*][bytes 64..128]`).

### 1.1 Refinement Partial Order ($\preceq$)

Write $q \preceq p$ ("$q$ is contained in / refines $p$") when every concrete byte addressed by $q$ is also addressed by $p$:

- **Prefix refinement:** any descendant path $(s_1, \dots, s_k, s_{k+1}, \dots)$ refines $(s_1, \dots, s_k)$ when $s_k$ has `Whole` byte scope.
- **Subscript refinement:** at the same field $f$, $\text{Key}(k) \preceq \text{Wildcard} \equiv \bot$, and $\text{Range}[lo_1, hi_1) \preceq \text{Range}[lo_2, hi_2) \iff lo_2 \le lo_1 \land hi_1 \le hi_2$.
- **Byte-interval refinement:** at the same leaf path, $[a_1, b_1) \preceq [a_2, b_2) \iff a_2 \le a_1 \land b_1 \le b_2$ (with $\infty$ as top endpoint), and $[a, b) \preceq \text{Whole}$.
- **Atomic points:** an atomic point $x \in \mathcal{U}$ is a maximally specific concrete address — either a concrete scalar/message path or a concrete single byte `(concrete_leaf_path, byte_offset)` (plus an open-ended tail sentinel representing bytes beyond any finite bound).

---

## 2. The Four Fixed Algebraic Classes

ProtoArc fixes exactly four algebraic interfaces over annotation type $A$ so the trie engine stays compact while concrete annotation semantics remain open (`proto/protoarc/mask_algebra.proto`):

| Class | Operations | Required Laws | Inverse / Exclusion |
|---|---|---|---|
| CommutativeMonoid (`MaskAnnotation`) | $0, \oplus$ | Associative, commutative, identity ($a \oplus 0 = a$) | None (monotone) |
| JoinSemilattice | $\bot, \sqcup$ | Commutative monoid + idempotent ($a \sqcup a = a$); induces $a \le b \iff a \sqcup b = b$ | None (monotone) |
| Lattice | $\bot, \top, \sqcup, \sqcap$ | Join- and meet-semilattice + absorption ($a \sqcup (a \sqcap b) = a$) | None (monotone) |
| AbelianGroup (`MaskGroup`) | $0, +, -$ | Commutative monoid + inverse ($a + (-a) = 0$) | Exact retraction ($a - b = a + (-b)$) and schema-free Möbius -1 exclusions |

### 2.1 Open Two-Tier Extensibility

1. **Tier 1 (Declarative Products):** A Protobuf message whose fields carry `[(protoarc.algebra).builtin = ...]` (extension `50402`) defines a product algebra operating component-wise. A product inherits the strongest class common to its components (e.g. a product of `AbelianGroup` and `JoinSemilattice` fields is a `CommutativeMonoid`, while its group-typed fields remain individually retractable).
2. **Tier 2 (Digest-Pinned Computations):** `CustomAlgebraSpec` pins pure combiner/negate/meet computations by digest. Soundness rests on (a) schema-driven registration checks over boundary and random triples, and (b) **canonical deterministic fold order** (strict ascending `FieldNumber` → `MapKey` → `IndexRange` → `ByteRange`) so validators can never diverge in `TreeHash`.

---

## 3. Möbius Representation and Effective Semantics

A `MaskTree<A>` stores sparse **local Möbius weights** $\delta_T(p) \in A$ on trie nodes `MaskNode<A>` (canonicalized so zero-weight leaves and zero-weight `byte_ranges` intervals are pruned, and adjacent equal-annotation byte intervals are coalesced).

### 3.1 Effective Evaluation

For any concrete point $x \in \mathcal{U}$ (path $p$ with optional byte offset $o$), the **effective value** is the cumulative sum of local weights along all ancestors of $x$ in $(\mathcal{P}, \preceq)$:

$$\mathrm{eff}_T(x) = \bigoplus_{p \succeq x} \delta_T(p)$$

Concretely, descending a path $p = (s_1, \dots, s_k)$ sums:
1. Root `local`,
2. At each step $s_j$: `slot.whole`, plus any matching `indices[i]` / `index_ranges` covering $i$ / `keys[k]`,
3. At the terminal step (when evaluating byte offset $o$): any `byte_ranges` interval $[a, b)$ containing $o$ at that node or any covering ancestor (e.g. `#1[*][bytes 64..128]` propagates down into `#1[42u][bytes 64..128]`).

### 3.2 Abelian Group Module Laws

For every $T, U \in \text{MaskTree}\langle A \rangle$ and every point $x \in \mathcal{U}$:

- **Pointwise addition:** $\mathrm{eff}_{T + U}(x) = \mathrm{eff}_T(x) + \mathrm{eff}_U(x)$
- **Pointwise subtraction:** $\mathrm{eff}_{T - U}(x) = \mathrm{eff}_T(x) - \mathrm{eff}_U(x)$
- **Canonical zero uniqueness:** $T.\text{is\_empty}() \iff \forall x \in \mathcal{U},\; \mathrm{eff}_T(x) = 0$
- **Canonical representation uniqueness:** $(\forall x \in \mathcal{U},\; \mathrm{eff}_T(x) = \mathrm{eff}_U(x)) \iff T = U$ (structurally identical canonical tries, hence identical `CommittedMaskTree` `TreeHash`)

---

## 4. Boolean Algebra of Regions

A `RegionMask` is backed by `MaskTree<i32>` (plus a dense 128-bit fast path for shallow fields) whose effective value at every point $x \in \mathcal{U}$ is an indicator in $\{0, 1\}$:

$$x \in R \iff \mathrm{eff}_R(x) = 1$$

Because `i32` is an abelian group, `RegionMask` represents arbitrary finite Boolean combinations — including exclusions like `#1[*] \ #1[7u]` or `#1[*][bytes 0..4096] \ #1[7u][bytes 64..128]` — without enumerating schemas or map keys or overflowing past 127 overlapping regions:

| Operation | Exact Pointwise Law ($\forall x \in \mathcal{U}$) | Algebraic Law |
|---|---|---|
| `empty()` ($\emptyset$) | $x \notin \emptyset$ | Bottom element |
| `all()` ($\top$) | $x \in \top$ | Top element (`local = +1` at root) |
| `complement()` ($\neg R$) | $x \in \neg R \iff x \notin R$ | $\delta_{\neg R} = \delta_\top - \delta_R$ |
| `intersect(R₁, R₂)` ($R_1 \cap R_2$) | $x \in R_1 \cap R_2 \iff x \in R_1 \land x \in R_2$ | Top-down Möbius restriction (`mobius_restrict`) |
| `difference(R₁, R₂)` ($R_1 \setminus R_2$) | $x \in R_1 \setminus R_2 \iff x \in R_1 \land x \notin R_2$ | $R_1 \cap \neg R_2$ |
| `union(R₁, R₂)` ($R_1 \cup R_2$) | $x \in R_1 \cup R_2 \iff x \in R_1 \lor x \in R_2$ | $R_1 + R_2 - (R_1 \cap R_2)$ (inclusion-exclusion) |
| `is_subset(R₁, R₂)` ($R_1 \subseteq R_2$) | $\forall x,\; x \in R_1 \implies x \in R_2$ | $(R_1 \setminus R_2).\text{is\_empty}()$ |
| `is_disjoint(R₁, R₂)` | $\neg \exists x,\; x \in R_1 \land x \in R_2$ | $(R_1 \cap R_2).\text{is\_empty}()$ |

### 4.1 Module Action of RegionMask on MaskTree

`MaskTree<A>` is a module over the Boolean ring `RegionMask`:

1. **Restriction (`T.intersect(R)`):**
   $$\mathrm{eff}_{T \cap R}(x) = \begin{cases} \mathrm{eff}_T(x) & \text{if } x \in R \\ 0 & \text{if } x \notin R \end{cases}$$
   Implemented via `mobius_restrict`, which prunes untouched fields (`fr_sum == 0`) and untouched map keys (`fr_sum == 0 && r_whole.is_empty()`), achieving $O(|R| + |T \cap R|)$ work rather than $O(|T|)$.
2. **Difference (`T.difference(R)`):** $T \cap \neg R$.
3. **Region scaling (`T.add_region(R, w)` / `retract_region(R, w)`):**
   $$\mathrm{eff}_{T + R \cdot w}(x) = \mathrm{eff}_T(x) + \mathbf{1}_R(x) \cdot w$$
   Every `+1` in $R$ emits $+w$ and every `-1` in $R$ emits $-w$ in a single $O(|R|)$ pass.
4. **Support extraction (`T.support_region(pred)`):** returns the exact canonical `RegionMask` $\{x \in \mathcal{U} \mid \text{pred}(\mathrm{eff}_T(x))\}$.

### 4.2 Safe Annotation Maps

Because $\mathrm{eff}_T(x)$ sums local weights from all ancestors, mapping local weights independently is **unsound** for arbitrary $f: A \to B$:

- **Theorem (Homomorphism Soundness):**
  $$\Big(\forall T, x:\; \mathrm{eff}_{\text{map\_local}(f, T)}(x) = f(\mathrm{eff}_T(x))\Big) \iff f(0_A) = 0_B \;\land\; \forall a, b \in A,\; f(a + b) = f(a) + f(b)$$
  `MaskTree::map_homomorphic(f)` runs in $O(|T|)$ under this precondition (testable with `verify_homomorphism`).
- **Theorem (Exact General Map via Top-Down Möbius Inversion):** For *any* function $f: A \to B$ with $f(0_A) = 0_B$ and $B: \text{MaskGroup}$ (including thresholds, clamps, nonlinear costs, and predicates), `MaskTree::map_effective(f)` computes
  $$\delta_{\text{out}}(p) = f\!\left(\mathrm{eff}_T(p)\right) - \sum_{q \succ p} \delta_{\text{out}}(q)$$
  in one top-down pass so $\mathrm{eff}_{\text{out}}(x) = f(\mathrm{eff}_T(x))$ holds identically at every point $x \in \mathcal{U}$.

---

## 5. Functor Algebra: Demand, Caching, and Vectorized Masked Maps

### 5.1 Pure Derivations and Demand Soundness

A pure derivation $D_i: \text{ProtoArc} \to V_i$ with read region $R_i \in \text{RegionMask}$ satisfies the **Frame Law**:

$$\forall T, \Delta:\quad \mathrm{write\_mask}(\Delta) \cap R_i = \emptyset \implies D_i(T \oplus \Delta) = D_i(T)$$

`FunctorDemand` stores the aggregate demand as a single `MaskTree<ZSet<DerivationId>>`:

$$\mathrm{demand} = \sum_{i} R_i \cdot \{D_i \mapsto +1\}$$

**Theorem (Sublinear Invalidation Soundness & Completeness):**
For any `write_mask` $W \in \text{RegionMask}$, let $M = \mathrm{demand}.\text{intersect}(W)$. Then:
1. Any derivation $D_i$ whose effective demand intersects $W$ has at least one strictly positive local weight in $M$ (since starting from $0$ at the root, reaching effective weight $> 0$ requires at least one positive local step along the path).
2. Extracting `dirty_i = M.support_region(|z| z.weight(&D_i) > 0)` over only the `DerivationId`s appearing with positive local weight in $M$ satisfies:
   $$\mathrm{affected\_derivations}(W)[D_i] = R_i \cap W \quad \forall D_i \text{ with } R_i \cap W \neq \emptyset$$
   with zero false negatives, zero false positives, and runtime $O(|W| + |\text{affected}|)$ independent of total inactive consumers.

### 5.2 Content-Addressed DerivedCache Retention and Singleflight Memoization

`DerivedCache<V>` supports two complementary content-addressed surfaces outside `ProtoNode`:

1. **Subtree-Keyed Cut-Pinned Cache (`(TreeHash, DerivationId) -> V`):**
   - **Pin Safety:** No entry whose `TreeHash` has pin count $> 0$ (via `pin_cut(root)`) is ever evicted by `reclaim_unpinned()` or `with_max_entries` capacity eviction.
   - **Deterministic Reclamation:** Once all cuts pinning `root` call `release_cut(root)`, its entries become eligible for immediate `reclaim_unpinned()` or LRU eviction on subsequent inserts.
2. **Region-Hash-Keyed Singleflight Memoization (`region_hash(mask) -> Arc<V>`):**
   - **Canonical Boundary Frontier Digest (`ProtoArc::region_hash`):** Domain-separated under `TAG_REGION_HASH = b"protoarc:v4:region-hash"`.
     - `mask == ∅` yields a deterministic empty-region digest independent of tree content.
     - `mask == ⊤` (`RegionMask::all()`) returns `self.root_hash(alg)` in $O(1)$ without descending.
     - **Frame Law (Non-Interference):**
       $$\forall T, \Delta, M:\quad \mathrm{write\_mask}(\Delta) \cap M = \emptyset \implies \mathrm{region\_hash}(T \oplus \Delta, M) = \mathrm{region\_hash}(T, M)$$
     - **Hot-vs-Cold Parity & $O(1)$ Boundary Short-Circuiting:** Any child `Message`, `ColdBytes`/`ColdString`, `ColdRepeated`, or `Radix16V1` `MerkleMap` wholly covered by $M$ (no exclusions beneath it) contributes its `TreeHash` directly without hydrating or descending; `region_hash` on a hot tree produces the exact same `TreeHash` as `region_hash_hydrating` on a dehydrated cold tree while reading **zero** disjoint sibling subtrees and **zero** fully-covered `Cold` boundary leaves. Partial `ByteRange` slices on `ColdBytes`/`ColdString` fetch only overlapping chunks plus their $O(\log_{\text{arity}} N)$ parent spine; without a `BlockStore`, descending into a `Cold` interior fails closed with `ArcError::{ColdNode, ColdBytes, ColdList}`.
   - **Code-and-Data Closure Digest and Unified Memo Key:** In a Harvard-architecture runtime (`code_root ⊥ data_root`), the closure digest of a pinned program is simply `ClosureDigest = region_hash(RX_reachable ∪ RO_reachable)`. Composing code, read-only constants, and input read demand $R_f$ yields a single canonical memoization key:
     $$K = \mathrm{region\_hash}\!\left(RX_{\text{reachable}} \cup RO_{\text{reachable}} \cup R_f\right)$$
     Mutating unreachable code pages, unreachable RO constants, or disjoint RW scratch leaves preserves $K$ bit-identically; mutating any reachable code, RO constant, or input leaf changes $K$ and invalidates cleanly.
   - **Confluent Fork Recombination:** Two divergent forks $T_A \neq T_B$ (with distinct full-tree `root_hash`es and distinct histories outside $M$) that agree on $M = RX \cup RO \cup R_f$ satisfy $\mathrm{region\_hash}(T_A, M) = \mathrm{region\_hash}(T_B, M)$ and automatically share the exact same memoized `Arc<V>` output.
   - **Concurrent Singleflight Coalescing (`get_or_compute_by_region`, `memoize_for_mask*`):** Because all region-hash methods take `&self`, $N$ parallel forks concurrently requesting the same `region_hash` synchronize through a per-key `(Mutex, Condvar)` in-flight table: **exactly one** leader thread executes `compute`, atomically publishes `Arc<V>` before waking waiters, and all $N$ threads receive `Arc::ptr_eq`-identical handles. A RAII guard cleans up the in-flight slot and wakes waiters on `Err` or panic so no caller can deadlock.

### 5.3 Shape-Preserving Vectorized Masked Maps

Given a shape-preserving byte-column kernel $k: [u8; W] \to [u8; W]$ over region $R = \#f[*][\text{bytes } o..o+W]$ (or any subset $R \subseteq \#f[*][\text{bytes } o..o+W]$):

- **Skipping untouched subtrees:** any key/index $j$ with $(R \cap \#f[j]) = \emptyset$ is never visited or cloned.
- **No-op copy avoidance:** if $k(\text{slice}) == \text{slice}$, the existing `Bytes` buffer is retained without reallocating.
- **Execution-mode invariance (Bit-Identity Theorem):** for every supported `HashAlgorithm` (SHA-256, BLAKE3, Keccak-256) and `RedactionMode`:
  $$\mathrm{root}\!\left(\text{masked\_map\_fixed\_bytes}(T, R, k, \text{ScalarInPlace})\right) = \mathrm{root}\!\left(\text{masked\_map\_fixed\_bytes}(T, R, k, \text{ColumnarBatch})\right) = \mathrm{root}\!\left(\text{masked\_map\_fixed\_bytes}(T, R, k, \text{ParallelColumnar})\right)$$

---

## 6. Disclosure Laws

ProtoArc's disclosure guarantees span three layers — **tree projections & Merkle proofs** (verified in Lean 4), **sub-value views & byte-range proofs** (`protoarc-view`), and **cumulative exposure accounting** (`ExposureTracker` / `MaskTree<A>`). All three share the same three-level product poset $\mathcal{P}$ and obey nine normative laws.

### 6.1 Tree-Level Projection and Merkle Soundness (Lean 4 Model and Rust Oracles)

Machine-checked Lean 4 proofs (0 `sorry`) live in [proofs/ProtoArcDisclosure.lean](../proofs/ProtoArcDisclosure.lean) over an abstract v0.4 record, edit, and Radix-16 walk model under hash injectivity; the broader Rust runtime surfaces (`RegionMask`, `PatchTree`, `MapFieldAbsenceProof`, and `FieldByteRangeProof`) are verified against these same laws by executable property and differential suites in protoarc-tree and protoarc-view.

- **Law D1 — Projection Non-Interference (modeled by `med_mask_non_interference`):**
  For any two states $T_1, T_2$ and region $M \in \mathrm{RegionMask}$ that agree on $M$ ($T_1 \equiv_M T_2$) while differing arbitrarily outside $M$:
  $$\mathrm{apply}(T_1, M) = \mathrm{apply}(T_2, M)$$
  under `RedactionMode::None` (PA3M). Under `RedactionMode::PlainHash` (PH3M), withheld leaves are replaced by typed digest stubs that preserve the canonical root. When low-entropy fields must also resist offline dictionary probing, the outer disclosure-plane salting layer (`UseClassSieve`, `EpochSaltKey`, and `SaltedRecordTree` with PFS1 proofs) commits leaves under deterministic per-plane, per-epoch PRF salts (`RedactionMode::SaltedHash` remains reserved in the core node format).
- **Law D2 — Incremental Disclosure Homomorphism (modeled by `disclosure_homomorphism`):**
  Applying a diff $\Delta$ (`FieldDiff` / `PatchTree`) and projecting to $M$ commute:
  $$\mathrm{apply}(T \oplus \Delta, M) = \mathrm{apply}(T, M) \oplus (\Delta|_M)$$
  No hidden edit outside $M$ can perturb the projected view or leak through an incremental delta.
- **Law D3 — Cryptographic Path Binding (modeled by `radix16_path_binding`, `qualified_radix16_disclosure_qed`):**
  Every `FieldProof`, `MapFieldAbsenceProof`, and `FieldByteRangeProof` verified against committed root $H = \mathrm{TreeHash}(T)$ cryptographically binds the exact `FieldPath` (including `Radix16V1` map-key nibbles and chunk coordinates) to the opened value or absence witness at $H$.

### 6.2 Sub-Value View & Byte-Range Proof Honesty

Executable law suites: [`crates/protoarc-view/tests/universal_decoder_laws.rs`](../crates/protoarc-view/tests/universal_decoder_laws.rs) and [`put_patch_and_disclosure_audit.rs`](../crates/protoarc-view/tests/put_patch_and_disclosure_audit.rs); full decoder semantics in [`docs/protoarc-view-spec.md`](protoarc-view-spec.md).

- **Law D4 — Concentric Three-Region Inclusion (`protoarc-view` Law 6):**
  For every field $f$ decoded by a `protoarc-view` decoder $D$ and proven by `FieldByteRangeProof`s $P$:
  $$\mathrm{carrier}(f) \;\subseteq\; \mathrm{read}(f) \;\subseteq\; \mathrm{opened}_{\text{chunk}}(P)$$
  where $\mathrm{carrier}(f)$ holds $f$'s value bits, $\mathrm{read}(f)$ holds every bit that decided $f$ (carrier plus lengths, delimiters, keys, page-length sentinels, and outer `Derived` framing), and $\mathrm{opened}_{\text{chunk}}(P)$ is the chunk-aligned plaintext interval actually revealed inside `FieldByteRangeProof::range_proof.opened` (e.g., 4 KiB chunks or `Pages` map entries).
- **Law D5 — Honest Opened-Chunk Accounting:**
  Whenever a proof $P$ is released to an audience $p$, disclosure accounting (`ExposureTracker::audit_byte_range_proofs`) MUST charge $\mathrm{opened}_{\text{chunk}}(P)$ — never merely $\mathrm{carrier}(f)$ or $\mathrm{read}(f)$ — because every sibling byte sharing an opened chunk is transmitted in plaintext. Secrets placed outside $\mathrm{opened}_{\text{chunk}}(P)$ (for example, in another 4 KiB chunk or another `Pages` map entry) remain hidden behind their sibling chunk digest.
- **Law D6 — Sub-Value Non-Interference & Minimal Hydration Sufficiency (`protoarc-view` Laws 1–3):**
  Mutating any bit disjoint from $D(T).\mathrm{read}$ leaves $D$'s outcome (including refusals) and per-field proofs invariant; conversely, hydrating strictly $D(T).\mathrm{read}.\mathrm{to\_region\_mask}()$ is sufficient to replay $D$ identically, including through nested `Derived` views.

### 6.3 Cumulative Exposure Accounting & Retraction

Design & `.proto` definitions: [`docs/protoarc-06-mask-algebra.md`](protoarc-06-mask-algebra.md) §3, §5; implementation: `ExposureTracker` and `MaskTree<A>` in `protoarc-tree`.

- **Law D7 — Path / Value / Version Exposure Stratification:**
  Disclosure tracking over audience $p$ separates three distinct information surfaces over $\mathcal{P}$:
  1. **Path exposure (`MaskTree<A>`):** structural region counts, delivery counts, cumulative cost, and quasi-identifier combination checks ($Q \subseteq \mathrm{support}(\mathrm{disclosures}[p] \cup \mathrm{cand})$).
  2. **Value exposure (`TreeHash` novelty):** content-addressed subtree digests distinguish re-releasing an already-disclosed value from releasing a newly mutated value.
  3. **Version exposure (cross-cut differencing):** $\mathrm{diff\_mask}(\mathrm{Cut}_1, \mathrm{Cut}_2) \cap \mathrm{req\_mask}$ isolates the exact region where releasing two cuts allows an adversary to difference the change between them.
- **Law D8 — Monotone Permanent History vs. Retractable Windows:**
  Permanent disclosure ledgers are monotone (append-only `AbelianGroup` increments that are never retracted, or `JoinSemilattice` upper bounds). Rolling-window budgets, active `ReadCeiling` grants, and regional `Hold`s use `AbelianGroup` subtraction so expiry or revocation removes the active allocation via exact Möbius inversion without erasing permanent exposure history.
- **Law D9 — Fail-Closed Sub-Value Boundary:**
  Any operation or wire codec that cannot represent `ByteRange` faithfully MUST fail closed (Section 7) rather than silently discarding a byte range or widening a sub-value disclosure into an enclosing whole-value release.

---

## 7. Fail-Closed ByteRange Boundary

To guarantee that sub-value byte ranges can never be silently dropped or widened into whole-value operations, ProtoArc enforces an explicit fail-closed boundary:

| Surface | Accepts ByteRange? | Behavior on ByteRange |
|---|---|---|
| `FieldPath` / `proto/protoarc/path.proto` (field 13) | Yes | Canonical structural and wire representation |
| `RegionMask`, `MaskTree<A>`, `CommittedMaskTree`, `FunctorDemand`, `ExposureTracker` | Yes | Exact interval algebra and Möbius inversion |
| `PatchTree` (PFD2 / `PAFD` v2) | Yes | Exact `BytePatchOp::Overwrite` and `BytePatchOp::Splice` diffs |
| `ProtoArc::prove_byte_range_path_with`, `verify_field_byte_range_proof`, `ByteRegion::prove_in` | Yes | Chunk-aligned `FieldByteRangeProof` (`opened >= requested`) |
| `ProtoArc::get`, `fork`, `hydrate_path`, `prove`, `prove_map_absence`, `witness_update` | No (fail-closed) | Returns `ArcError::ByteRangeNotSupported { field_number }` |
| `FieldDiff::encode` (PFD1 diff codec) | No (fail-closed) | Returns `DiffCodecError::ByteRangeNotSupported { field_number }` |
| Downstream custom path codecs | Fail-closed | Must explicitly reject or preserve `FieldPathElement.byte_range` (field 13) rather than silently discarding it |
