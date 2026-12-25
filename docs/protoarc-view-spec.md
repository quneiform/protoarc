# `protoarc-view` — Formal Traced-View Specification & ArcStar Unification Plan

**Status:** Normative formal specification for `protoarc-view` (`crates/protoarc-view`; see [`crates/protoarc-view/README.md`](../crates/protoarc-view/README.md)) and architectural record of unifying `internal/arcstar/*` as first-class features of `protoarc`.
**Executable Law Suites:** `crates/protoarc-view/tests/laws.rs`, `form.rs`, `abci_evm_decoders.rs`, `put_patch_and_disclosure_audit.rs`, and `universal_decoder_laws.rs`.

---

## 1. Purpose and Core Model

A `ProtoArc` tree assigns every Protobuf field a structural `FieldPath`, stopping at opaque `bytes` leaves. A **view** continues inside those bytes without rewriting or repacking the underlying tree:

- The source bytes remain verbatim in the `ProtoArc` (as a single `bytes` field via `InTree`, a paged `map<uint64, bytes>` via `Pages`, or bytes projected out of an outer view via `Derived`).
- A decoder reads through a `Traced<&dyn Bytes>` adapter and returns `Read<View>`:
  - `outcome: Result<View, Refusal>` — either a decoded `ProtoNode` plus per-field provenance `parts: BTreeMap<FieldPath, Part>`, structural framing `shape: ByteRegion`, and unparsed `rest: ByteRegion`, or a deterministic `Refusal { at, why }`.
  - `read: ByteRegion` — every bit in the underlying `ProtoArc` tree inspected to produce `outcome` (whether `Ok` or `Err`).
- Each decoded field carries a `Part`:
  - `carrier: ByteRegion` — the bits in the underlying tree that encode the field's value.
  - `read: ByteRegion` — every bit in the underlying tree that decided the field's value (its `carrier` plus any lengths, delimiters, type tags, page-length sentinels, offsets, or outer framing that located it).

Because `ByteRegion` maps directly into ProtoArc 0.7's `RegionMask` (`to_region_mask`), `CommittedMaskTree` (`to_committed_mask_tree`), and `FieldByteRangeProof` (`prove_in`), **there is only one Merkle tree, one path algebra, and one proof system** across structured Protobuf fields and arbitrary embedded binary formats (`http`, `form`, `base64`, `rlp`, `ssz`, `json`, `celestia`, and schema-driven `der` / C `layout`).

---

## 2. Abstract Semantics of `Bytes` Sources

Let $\Sigma = \{0, 1\}$ and let a `ProtoArc` tree state $T$ map each concrete `bytes` leaf path $p$ to a finite bit sequence $T(p) \in \Sigma^*$ of byte length $|T(p)|_B$.

A `ByteRegion` $R$ is a finite map from concrete `FieldPath`s to coalesced half-open bit intervals $[a, b) \subseteq \mathbb{N}$ (where $b = \text{u64::MAX}$ denotes the open-ended tail $[a, \infty)$ used to represent insertions/removals that shift all subsequent bytes and length).

For any two tree states $T, T'$ and region $R$, write $T \equiv_R T'$ when for every $(p, [a, b)) \in R$:
- Every bit at index $i \in [a, b)$ inside $T(p)$ equals the bit at index $i$ inside $T'(p)$, and
- For any sentinel bit at $i = 8 \cdot |T(p)|_B$ included in $R$, $|T(p)|_B = |T'(p)|_B$.

### 2.1 Source Semantics

| Source | Carrier Mapping | Read-Region Mapping |
|---|---|---|
| **`InTree(T, p)`** | Identity on bits of leaf $p$ | Identity on bits of leaf $p$; calling `len()` or failing `has(n)` records the end-sentinel bit `8 * len .. 8 * len + 1` |
| **`Pages(T, f, P, L)`** | Cuts `[a, b)` across `f[page_id]` at stride $8P$ | Same cut, **plus** the 2-bit page-length sentinel `[8P - 1, 8P + 1)` on every touched page (because `Pages::read` refuses a page whose byte length differs from $P$) |
| **`Derived(over, bytes, pieces, end)`** | Pulls bits backward through contiguous `Piece` mappings `(bytes, from, unit)` to `over.carrier(...)` | Pulls bits backward through `Piece`s, unioning `piece.because` and `over.read_region(...)`, plus `end` whenever `bits.end > 8 * len` |

---

## 3. The Six Universal Decoder Laws

Every decoder $D: \text{&dyn Bytes} \to \text{Read}\langle\text{View}\rangle$ in `protoarc-view` MUST satisfy the following six laws (verified mechanistically across all decoders in `tests/laws.rs` and `tests/universal_decoder_laws.rs`):

### Law 1 — Non-Interference (Frame Law)
For any tree states $T, T'$ differing only on written region $W$ (so $T \equiv_{\neg W} T'$):
1. **Whole-outcome stability (including refusals):**
   $$D(T).\text{read} \cap W = \emptyset \implies D(T).\text{outcome} = D(T').\text{outcome}$$
2. **Shape stability:**
   $$D(T) = \text{Ok}(V) \land D(T') = \text{Ok}(V') \land V.\text{shape} \cap W = \emptyset \implies \text{dom}(V.\text{parts}) = \text{dom}(V'.\text{parts})$$
3. **Field-level stability (`View::touched`):**
   $$\forall p \in \text{dom}(V.\text{parts}):\quad V.\text{parts}[p].\text{read} \cap W = \emptyset \implies V.\text{node}[p] = V'.\text{node}[p]$$

*Consequence:* `View::touched(&written)` and `FunctorDemand::affected_derivations(&written_mask)` have **zero false negatives**.

### Law 2 — Sufficiency (Minimal Hydration Law)
Let $T|_{\text{read}}$ be any tree state agreeing with $T$ on $D(T).\text{read}$ while having arbitrary/scrambled bytes everywhere outside $D(T).\text{read}$ (preserving leaf lengths whenever the end sentinel was read). Then:
$$D(T|_{\text{read}}).\text{outcome} = D(T).\text{outcome}$$

*Consequence:* Hydrating *only* `D(T).read.to_region_mask()` is strictly sufficient to replay `D` identically on a light client, validator, or sandboxed worker.

### Law 3 — Composition Law (`Derived`)
When an inner decoder $D_2$ runs over a `Derived` byte slice produced by outer decoder $D_1$:
1. **Carrier pullback:** $\text{carrier}(D_2 \circ D_1) = D_1^{-1}(\text{carrier}(D_2)) \subseteq \text{read}(D_2 \circ D_1)$.
2. **Framing preservation:** $\text{read}(D_2 \circ D_1) \supseteq \text{because}(D_1) \cup D_1^{-1}(\text{read}(D_2))$.
3. **End-to-end non-interference:** mutating any byte outside $\text{read}(D_2 \circ D_1)$ (for example, an HTTP `Authorization` header outside a JSON-RPC body, or sibling Celestia DA shares) preserves both $D_2$'s decoded value and its `FieldByteRangeProof`.

### Law 4 — Canonical Strictness (Anti-Malleability)
For formats whose security depends on unambiguous parsing (`http`, `rlp`, `json`, `celestia`/`TxRaw`, `der`), decoders MUST refuse non-canonical or ambiguous encodings rather than silently normalizing them:
- **`http`:** refuses ambiguous framing (`Content-Length` + `Transfer-Encoding`, bare LF, duplicate critical headers).
- **`rlp`:** refuses non-minimal length prefixes, single bytes `< 0x80` wrapped in `0x81`, leading zeros in integer lengths, and trailing bytes.
- **`json`:** refuses duplicate object keys, trailing commas, leading zeros in numbers, unescaped control characters, and trailing tokens.
- **`ssz`:** enforces strictly monotonic in-bounds variable offsets and exact container length when decoding the full container; `read_fixed_field` reads strictly `[offset..offset+width)`.
- **`celestia`:** refuses unsupported share versions (`> 1`), truncated shares, and malformed `TxRaw` wire tags or non-minimal varints.

*Consequence:* No parser-differential attack can produce two distinct views or smuggle bytes past a verifier.

### Law 5 — Lens `put` Laws (For Mutable Views)
Whenever a decoder supports in-place editing via `protoarc_view::put(tree, view, field, new_value)`:
1. **Locality:** If `put` succeeds, the resulting `FieldDiff` modifies *only* bits inside `view.parts[field].carrier` (never altering framing or sibling fields); otherwise it fails closed with `PutError`.
2. **PutGet:** Re-decoding the mutated tree yields `new_value` at `field` and leaves every other field with disjoint `read` region unchanged.
3. **GetPut:** Putting back the existing value yields a tree identical to the original.

### Law 6 — Three-Region Disclosure Honesty Law
Every decoded field and every cryptographic proof over it obeys the concentric inclusion chain:

$$\mathrm{carrier}(f) \;\subseteq\; \mathrm{read}(f) \;\subseteq\; \mathrm{opened}_{\text{chunk}}(f)$$

where:
- $\mathrm{carrier}(f)$ is the exact bit range holding field $f$'s value (`Part::carrier`),
- $\mathrm{read}(f)$ is the exact bit range required to decide $f$'s value (`Part::read`), and
- $\mathrm{opened}_{\text{chunk}}(f)$ is the chunk-aligned byte interval actually revealed by `FieldByteRangeProof::range_proof.opened` (typically aligned to `chunk_size = 4096` B for values above `inline_bytes_threshold`).

**Disclosure rule:** Redaction and `ExposureTracker` accounting MUST charge $\mathrm{opened}_{\text{chunk}}(f)$ (not merely $\mathrm{carrier}(f)$) whenever a `FieldByteRangeProof` is released, because bytes sharing the same leaf chunk are disclosed in plaintext inside the proof. Conversely, any secret placed outside $\mathrm{opened}_{\text{chunk}}(f)$ (for example, in another 4 KiB chunk or another `Pages` map entry) is cryptographically hidden behind its sibling chunk digest.

---

## 4. `protoarc-view` Decoders Shipped in 0.7

| Module | Domain | Entry Points | Composes via `Derived`? |
|---|---|---|---|
| `http` | HTTP/1.1 requests & chunked bodies | `request`, `body` | Yes (`body` → `Derived`) |
| `form` | `application/x-www-form-urlencoded` | `fields` | Yes |
| `base64` | Strict RFC 4648 Base64 | `decode` | Yes (returns `Derived`) |
| `rlp` | Canonical Ethereum RLP & EIP-1559 txs | `decode`, `eip1559_tx`, `list_item_bytes` | Yes (`list_item_bytes` → `Derived`) |
| `ssz` | Ethereum Beacon SSZ containers | `read_fixed_field`, `decode`, `variable_field_bytes` | Yes (`variable_field_bytes` → `Derived`) |
| `json` | Strict RFC 8259 JSON / JSON-RPC | `parse`, `object_path`, `object_string_path` | Yes (runs over `http::body`) |
| `celestia` | Celestia 512 B DA shares & Cosmos `TxRaw` | `read_share_namespace`, `decode_share`, `share_payload`, `decode_tx_raw`, `tx_raw_field_bytes` | Yes (`share_payload`, `tx_raw_field_bytes` → `Derived`) |

---

## 5. Architectural Decision: Unifying `internal/arcstar/` Into `protoarc`

Historically, `internal/arcstar/` held four private crates (`protoarc-arcstar`, `protoarc-der`, `protoarc-layout`, `protoarc-view`). With ProtoArc 0.7 shipping `ByteRange`, `FieldByteRangeProof`, `Radix16V1` map proofs, and `MaskTree` byte-range algebra directly in core `protoarc-rule` and `protoarc-tree`, **"ArcStar" is no longer a separate tree or proof format — it is a feature of `protoarc`.**

### Crate & Feature Structure (Executed in 0.7)

The project stays unified under **`protoarc`**:

1. **`crates/protoarc-view`** (promoted to a first-class workspace crate and `[build.protoarc-view]` `Qrate.toml` unit, optional `protoarc` feature `view`):
   - Core traced-lens engine (`Bytes`, `InTree`, `Pages`, `Derived`, `Traced`, `ByteRegion`, `View`, `Part`, `put`, `put_patch`) plus `http`, `form`, `base64`, `rlp`, `ssz`, `json`, and `celestia`.
   - All decoders satisfy the six universal laws in §3 and prove directly against the enclosing `ProtoArc` root via `ByteRegion::prove_in` (`protoarc_rule::FieldByteRangeProof`).
2. **Unified `protoarc-der::view` and `protoarc-layout::view` over `protoarc-view::Bytes`:**
   - Both DER/X.509 (`protoarc_der::view`) and C struct layouts (`protoarc_layout::view`) now compose directly over `Pages` / `InTree` / `Derived` and prove individual fields against the enclosing `ProtoArc` root via `ByteRegion::prove_in` (including single-page `Radix16V1` guest-RAM C-struct proofs), while preserving `DerScheme` (`EncodingScheme`) and `from_layout`.
3. **Declarative schema lowerings (`internal/arcstar/crates/protoarc-arcstar`, `protoarc-der`, `protoarc-layout`):**
   - Wired into `Qrate.toml` inside `# INTERNAL-ONLY-BEGIN ... # INTERNAL-ONLY-END` so `qm` builds them natively while Copybara keeps `internal/` private until extension numbers `50871`/`50872` and `roots.pem` test licensing are signed off for public export.
   - `protoarc-arcstar::root::POOL` now accepts schemas that also carry `protoarc.sieve` (`50401`) and `protoarc.algebra` (`50402`) without changing existing `schema_root` hashes.
   - Legacy `protoarc-arcstar::RangeProof` / `ChunkLevels` remain temporarily for backward compatibility with existing `qos`/`arcstar-memory` callers and bridge losslessly into `protoarc_rule::ByteRangeProof` / `protoarc_tree::BytesChunkLevels`.
