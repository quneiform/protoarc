---
title: "\\textbf{ProtoArc: Verifiable Structural Sharing for Versioned Protocol Buffers}"
author:
  - "Brian Retford (Quneiform / Studio81)"
  - "Gemini (Google DeepMind — Neon/Carbon), ChatGPT (OpenAI — Astra)"
date: "v0.3 Technical Paper (Commitment Format v3) — December 2026"
documentclass: article
classoption:
  - twocolumn
  - 10pt
geometry:
  - margin=0.58in
  - columnsep=0.23in
header-includes:
  - \usepackage[T1]{fontenc}
  - \usepackage{lmodern}
  - \usepackage{microtype}
  - \usepackage{booktabs}
  - \usepackage{graphicx}
  - \usepackage{amsmath,amssymb}
  - \usepackage{tikz}
  - \usetikzlibrary{positioning,arrows.meta,calc}
  - \makeatletter
  - \renewcommand\section{\@startsection{section}{1}{\z@}{-1.35ex \@plus -0.35ex \@minus -0.2ex}{0.5ex \@plus 0.15ex}{\normalfont\normalsize\bfseries}}
  - \renewcommand\subsection{\@startsection{subsection}{2}{\z@}{-1.0ex \@plus -0.25ex \@minus -0.15ex}{0.35ex \@plus 0.1ex}{\normalfont\small\bfseries}}
  - \makeatother
  - \setcounter{topnumber}{3}
  - \setcounter{dbltopnumber}{2}
  - \renewcommand{\topfraction}{0.88}
  - \renewcommand{\dbltopfraction}{0.88}
  - \renewcommand{\textfraction}{0.10}
  - \renewcommand{\floatpagefraction}{0.80}
  - \renewcommand{\dblfloatpagefraction}{0.80}
  - \setlength{\textfloatsep}{8pt plus 2pt minus 2pt}
  - \setlength{\dbltextfloatsep}{8pt plus 2pt minus 2pt}
  - \setlength{\abovecaptionskip}{4pt}
  - \setlength{\belowcaptionskip}{0pt}
  - \setlength{\parskip}{1.35pt}
  - \setlength{\parindent}{0.9em}
  - \sloppy
abstract: |
  When a small part of a large Protocol Buffer changes, how much of the message must a system copy, hash and retrieve? ProtoArc represents messages as immutable field trees. Versions share unchanged subtrees, and a store can replace a resident subtree with its digest without changing the root. We evaluate this design across retained versions, selective reads, caches and speculative branches. For 64 to 256 versions of a 256 KB record with nested edits, structural sharing reduced retained heap by a factor of 119 to 120 relative to deep copies. The advantage narrowed as edits grew denser. For a single 180-byte message, eager tree construction took 2.48 $\mu$s, compared with 0.60 $\mu$s for Prost and 0.16 $\mu$s for a borrowed Buffa view. In a paired experiment, we changed the physical layout of the authenticated map while preserving its commitment. Across 64 branches with eight edits each, the compact layout reduced incremental heap by 86.7\% and median time to construct and hash a branch by 40.3\%. These results identify when retaining structure pays for its initial cost and how much of that cost depends on the in-memory layout.
---

# 1. Introduction: Why Structured Data Breaks Under Versioning and Partial Visibility

\begin{figure}[t]
\centering
\begin{tikzpicture}[
  node distance=4.0mm and 6.5mm,
  box/.style={draw, rounded corners=2pt, font=\scriptsize\ttfamily, inner sep=2.2pt, align=center},
  hot/.style={-{Stealth[length=4pt]}, thick},
  cold/.style={-{Stealth[length=4pt]}, dashed, thick}
]
  \node[box] (r1) {Branch $A$\\root $h_A$ (\texttt{PA3M})};
  \node[box, right=6.5mm of r1] (r2) {Branch $B$\\root $h_B$ (\texttt{PA3M})};
  \node[box, below left=6.5mm and -5.0mm of r1] (w1) {Subtree $\alpha$\\(prior state)};
  \node[box, below=6.8mm of $(r1)!0.5!(r2)$] (geo) {Shared Subtrees\\(\texttt{Arc}, $h_S$)};
  \node[box, below right=6.5mm and -5.0mm of r2] (w2) {Subtree $\beta$\\(mutated path)};
  \draw[hot] (r1) -- (w1);
  \draw[hot] (r1) -- node[left, font=\tiny] {\texttt{Hot}} (geo);
  \draw[cold] (r2) -- node[right, font=\tiny] {\texttt{Cold($h_S$)}} (geo);
  \draw[hot] (r2) -- (w2);
\end{tikzpicture}
\caption{Divergent branches $A$ and $B$ share unchanged subtrees by \texttt{Arc}. Dehydrating \texttt{Hot(Arc)} into \texttt{Cold($h_S$)} preserves ancestor v3 digests bit-for-bit.}
\label{fig:cow}
\end{figure}

\begin{figure}[b]
\centering
\includegraphics[width=\columnwidth]{figures/fig1_crossover.pdf}
\caption{\textbf{Headline Crossover (Section 4):} Retained versions and edit patterns (median $\pm$ IQR). Structural sharing cuts retained heap by 119--120$\times$ on sparse nested edits while narrowing as edits grow dense.}
\label{fig:rq1}
\end{figure}

Many computational systems discard intermediate states, resolve competing representations early, and materialize complete records before determining what a consumer requires. Applications involving autonomous agents, collaborative state, speculative execution, and selectively disclosed records invert those tradeoffs: existing Rust Protocol Buffer runtimes such as `prost` [1] and zero-copy view decoders such as `buffa` [2] optimize stateless wire throughput, leaving multi-version retention, partial cold hydration, and projection-level cache identity to application wrappers.

> **Central Proposition:** *Can a single authenticated representation efficiently support versioning, selective retrieval, and visibility-scoped reuse of structured data---and under what workload conditions do simpler conventional baselines remain superior?*

We present `protoarc` (commitment format v3), a standalone synchronous Rust library that models a Protocol Buffer message as an immutable, content-addressed field tree (`ProtoArc`). Unchanged subtrees are shared in memory via `Arc<ProtoNode>` (`NodeRef::Hot`) and persisted as content-addressed blocks (`NodeRef::Cold(TreeHash)`) without changing any ancestor digest (Figure \ref{fig:cow}).

**Evaluated Workloads.** To test where structural sharing helps and where simpler baselines remain superior, we evaluate `protoarc` across five representative workloads---longitudinal clinical records (4--256 KB Synthea/HL7 FHIR [3]), production cache traffic (1M ops from Twitter Cluster 52 [12] + loopback Memcached/ConnectRPC), stateful authorization (`cedar-policy 4.15.0` [4] with 67-role RBAC), blockchain state streaming (`ChainState` pub/sub, cursors, and `WatchSet`s), and authenticated storage (Commonware QMDB `2026.11.0` + compact `MerkleMap`)---plus a representation experiment evolving the commitment profile (`PARC3` v1 $\to$ v2) over existing workloads (Section 3, Appendix A).

**Paper Roadmap.** Section 2 explains how `protoarc` represents structure, identity, and disclosure (byte-level grammar and 7 executable spec vectors live in Appendix C). Section 3 introduces the workloads, independent variables, and baselines (full oracle and provenance details live in Appendix B). Sections 4--7 report our empirical findings across versioning, selective retrieval, downstream caching/policy/streaming, and commitment-preserving layout evolution; Sections 8--9 examine security boundaries and when to adopt `protoarc`.

# 2. How ProtoArc Works: Structure, Identity, and Disclosure

## 2.1 Sharing Unchanged Structure Across Versions

A `ProtoArc` wraps an `Arc<ProtoNode>` root with an immutable `RedactionMode` fixed at construction. Each `ProtoNode` stores a `BTreeMap<u32, FieldValue>` sorted by protobuf field number, a `Vec<UnknownField>` preserving unrecognized wire tags in arrival order, and a lazy algorithm-indexed `OnceLock` cache of computed `TreeHash`es. Child sub-messages are referenced via `NodeRef`:

- **`NodeRef::Hot(Arc<ProtoNode>)`**: resident in-memory subtree supporting $O(1)$ `Arc` cloning and pointer-equality (`Arc::ptr_eq`) fast paths.
- **`NodeRef::Cold(ColdRef)`**: one or more algorithm-tagged 32-byte `TreeHash` commitments addressing serialized v3 blocks in a `BlockStore`, hydrated on demand along selected paths.

**Residency and Commitment vs. Knowledge and Authority.** `NodeRef::Hot` and `NodeRef::Cold` describe *physical residency*, while `TreeHash` and `PlainHash` `Stub`s establish *cryptographic commitment*. Neither establishes what a participant knows or is authorized to observe; policy evaluation, disclosure authority, and accounting remain orthogonal runtime concerns (e.g., Cedar [4], OpenFGA [11], or Qune) built atop `protoarc`.

**Explicit Presence, Chunked Lists & `fork(diff)`.** Following Protobuf Edition 2023 [7], `ProtoNode` distinguishes explicit presence (`FieldEdit::set`) from omission (`FieldEdit::remove`), addressing fields, list elements, and map entries via typed `FieldPath`s. To prevent $O(N)$ copying on large lists, format v3 automatically promotes repeated fields exceeding `COLLECTION_THRESHOLD = 16` elements into a **4-ary Merkle list collection** (leaf chunk width 16), bounding point updates and appends to $O(\log_4 N)$; large `bytes`/`string` values split similarly into balanced chunk trees. `ProtoArc::fork(diff)` applies batched edits in a single bottom-up pass, rebuilding each touched ancestor once while sharing all untouched `Arc<ProtoNode>`, chunk, and leaf allocations in $O(1)$.

## 2.2 Proving What Changed Without Exposing What Didn't

**Unified v3 Commitments & `Hot`/`Cold` Invariance.** Commitment format v3 unifies in-memory hashing and persisted block serialization: every message node $N$ hashes a single canonical minimal-LEB128 body $\mathrm{body}(N)$ under a pluggable `HasherAlg` (`SHA-256` or `BLAKE3`), and every child sub-message, chunked byte/string tree, or 4-ary list collection enters $\mathrm{body}(N)$ exclusively through its `(alg_id, 32-byte digest)` pair (exact wire grammar and seven executable specification vectors are detailed in Appendix C). Dehydrating `NodeRef::Hot(Arc<ProtoNode>)` into `NodeRef::Cold(ColdRef)` therefore leaves every ancestor `TreeHash` bit-for-bit invariant.

**Two Redaction Modes & Verifier Attribution.** Authenticated selective disclosure faces a fundamental tension: should a redacted view preserve an *unchanged view digest across hidden edits* (maximizing cache reuse), or preserve the *original unredacted root digest* (enabling direct third-party verification)? Format v3 makes this trade-off explicit via two node-immutable modes:

1. **`RedactionMode::None` (`PA3M` --- Projected `Selection` Roots):** `ProtoArc::select_hydrating` walks only selected `FieldPath` prefixes, leaving unselected `Cold` blocks unhydrated and omitting unselected fields from the returned `Selection` tree. Any mutation confined to omitted paths leaves $h_A = \mathrm{TreeHash}(V(F, A))$ unchanged, enabling $O(1)$ visibility-equivalence caching and physical omission of withheld bytes. Because $h_A \neq h_F$, linking $h_A$ to canonical root $h_F$ requires an authority attestation (e.g., a signed projection receipt), and global-root `FieldProof` witnesses under `None` expose inline sibling scalars in traversed ancestors.
2. **`RedactionMode::PlainHash` (`PH3M` --- Canonical-Root-Preserving `Stub`s):** Each field value and collection element is pre-wrapped in a value digest; during `select`, omitted fields and unhydrated chunks are replaced in place by `Stub` entries carrying their digest. The redacted tree retains the exact canonical root ($h_{\text{redacted}} = h_F$) and hides inline sibling scalars in `FieldProof` witnesses. The trade-off is that $h_F$ changes whenever any stubbed field mutates (forfeiting hidden-edit cache invariance), hashing costs rise by 1.34--1.78$\times$ (Section 4), and unsalted `Stub` digests over low-entropy scalars require salted commitments (`SaltedHash`) to resist offline guessing.

## 2.3 Separating Logical Value, Commitment Profile, and Physical Layout

`protoarc` separates three concerns that monolithic codecs conflate: a message's *logical Protobuf value* (canonical wire bytes interoperable with `prost` [1] and `buffa` [2]), its *commitment profile* (`PARC3` / `PATD`, which fixes the rules mapping a value to its `TreeHash`), and its *physical memory and storage layout* (which can evolve without changing commitments, as Section 7.2 demonstrates).

Built atop `buffa` and `buffa-descriptor` (`0.9.2`) [2], `CompiledSchema` provides single-pass wire decoding and canonical wire emission (`CanonicalScheme`, `ExactScheme`, `CosmosAdr027Scheme`, `DeclaredScheme`), while `root_from_wire` computes format-v3 SHA-256 commitments directly from wire bytes without materializing a tree. `ShardedBlockStore<S>` and `StoreBackedTree` layer bounded caching over persisted v3 blocks; under `feature = "mmap"`, large immutable leaves pack into 8-byte-aligned `SlabPin` mappings compatible with zero-copy `buffa::MessageView<'a>`. Cold decoding enforces `max_depth = 64` and canonical ordering, with `DecodeOptions::untrusted()` verifying every block digest on load and `DecodeOptions::trusted()` skipping re-hashing inside trusted memory boundaries.

# 3. Workloads & Evaluation

## 3.1 Representative Workloads

Rather than relying on synthetic microbenchmarks alone, we evaluate `protoarc` across five real-world systems workloads---each isolating a distinct operational question---plus a sixth representation experiment that holds application workloads fixed while evolving the commitment profile (Table \ref{tab:workloads}).

\begin{table}[t]
\centering
\caption{Evaluated workloads and the systems questions each isolates. The sixth entry is a representation experiment run over existing workloads (Appendix A).}
\label{tab:workloads}
\scriptsize
\setlength{\tabcolsep}{3.5pt}
\begin{tabular}{@{}p{0.34\columnwidth}p{0.62\columnwidth}@{}}
\toprule
\textbf{Workload} & \textbf{Systems question} \\
\midrule
Longitudinal clinical records (FHIR [3]) & How expensive is retaining a patient's evolving history across sparse and dense edits? \\
Production cache traffic (Twitter C52 [12]) & How much previously computed work remains reusable across visibility classes and TTLs? \\
Stateful authorization (AWS Cedar [4]) & How cheaply can we speculatively evaluate and reject proposed state transitions? \\
Blockchain state streaming (`ChainState`) & How efficiently can consumers follow independent subsets of evolving state and replay history? \\
Authenticated storage (QMDB) & How does structured persistence compose with conventional authenticated KV storage? \\
\midrule
Commitment profile evolution (\texttt{PARC3} v1$\to$v2) & \emph{Representation experiment:} Can we improve map performance while preserving wire semantics? \\
\bottomrule
\end{tabular}
\end{table}

## 3.2 Evaluation Dimensions

Whether an immutable field tree outperforms a conventional codec depends on six independent variables that engineers can recognize in their own systems:

1. **Record size and structural complexity:** from 180 B flat messages to 256 KB deeply nested records with 64--100 keyed sections and $\ge 20$ list elements.
2. **Retained versions and speculative branches:** single-shot reads ($V=1$) versus $V \in \{4, 16, 64, 256\}$ retained historical snapshots or 64 concurrent speculative candidates.
3. **Mutation density and locality:** single-scalar edits, 3-field nested edits, correlated list+map edits, and dense batch rewrites touching 1\%--90\% of a record.
4. **Disclosure fraction and locality:** selective cold reads disclosing 1\%--100\% of a record across contiguous versus scattered section selections.
5. **Consumers and visibility classes:** $K \in \{1, 4, 16, 64\}$ distinct view masks, 256 streaming subscribers, and 1,024 predicate watchers.
6. **Authentication and verification requirements:** deferred (lazy) roots, eager SHA-256 / BLAKE3, `PlainHash` stubs, and untrusted versus trusted cold block verification.

## 3.3 Baselines and Measurement

We compare `protoarc` against strong, idiomatic Rust baselines matched to each workload: **`prost` (`0.14`)** [1] (owned decode/clone/encode), **`buffa` (`0.9.2`)** [2] (zero-copy borrowed `MessageView` and owned clone), **Root-COW** (`Arc<Message>` with `Arc::make_mut`), **static field-dependency indexing** (path-based invalidation without hashing), **`cedar-policy` (`4.15.0`)** [4] with both full and minimal `Entities` hydration plus policy indexing, and **Commonware QMDB (`2026.11.0`)** (`fixed::Db` and `variable::Db`).

Across all arms, we measure five principal quantities: per-operation **latency** ($\mu$s), incremental **retained live heap** (KiB/MiB via a custom `#[global_allocator]`), cumulative **allocation churn**, **bytes fetched** per byte disclosed (read amplification), and **redundant downstream work** (cache invalidations, L2 misses, origin bandwidth, and broadcast bytes).

All main-study experiments run on an Apple M4 Max (ARMv8 SHA2, `rustc 1.100.0 --release`) under `--require-clean-git` (741 trials, 732 passing **41,110 deduplicated semantic-oracle assertions**, 9 non-cryptographic timing controls marked `not_applicable`, 0 failures), reporting across-repetition **medians** and **interquartile ranges (IQR)**; Section 7.2 uses a paired single-binary experiment (`paper/compact-map/`). Full hardware specs, equivalence oracles, statistical methodology, and notebook reproduction instructions appear in **Appendix B**.

# 4. When Structural Sharing Pays Off — and When It Doesn't

Figure \ref{fig:rq1} and Table \ref{tab:backends} evaluate single-message overhead and multi-version scaling across single-clone `prost` (`0.14`), single-clone `buffa` (`0.9.2`), **Root-COW** (`Arc<PatientRecord>` using `Arc::make_mut`), **`ProtoArc` Hot COW**, and **`ProtoArc` Cold+Cache** (`StoreBackedTree`, 64 MiB cache budget) on longitudinal FHIR-shaped `PatientRecord`s [3] containing demographics, billing, confidential notes, encounters, $\ge 20$ observations (exercising v3 4-ary Merkle list collections), and 64 keyed clinical sections.

\begin{table}[t]
\centering
\scriptsize
\setlength{\tabcolsep}{2.8pt}
\resizebox{\columnwidth}{!}{%
\input{figures/table1_backends.tex}
}
\caption{Backend comparison (median $\pm$ IQR): stateless 180 B (\texttt{0.5KB}) control vs.\ $V=64$ retained versions under 3-field nested sub-message edits on 32 KB and 256 KB records.}
\label{tab:backends}
\end{table}

**The cost of the first read.** A borrowed Buffa view of the 180-byte control took 0.16 $\mu$s. Prost took 0.60 $\mu$s to decode the same input, and building a ProtoArc tree took 2.48 $\mu$s. If a reader needs the message just once, constructing the entire tree adds work with little prospect of reuse.

**Retaining versions.** The result changes for 64 retained versions of the 256 KB message. For a nested edit, cloning the Prost message took 20.80 $\mu$s per version and retained 17.07 MiB. A hot ProtoArc fork took 0.97 $\mu$s and retained 146.7 KiB across all versions. Sharing the entire message behind one reference-counted pointer does little for this workload because every version writes into the message.

**Edit shape, edit density, and borrowed views.** At the same size and history length, a top-level scalar update cost 0.38 $\mu$s in the hot tree. An edit involving both a collection and a map took 6.88 $\mu$s. Updating six of the 64 sections cost 8.63 $\mu$s, and updating 32 cost 21.27 $\mu$s, approaching the cost of cloning a record. Figure \ref{fig:rq9} characterizes this crossover directly: with 16 retained versions and 32 of 64 sections edited (50\% density), the deferred fork took 16.38 $\mu$s against 13.84 $\mu$s for a Prost clone. For read-only work, retaining one borrowed view was decisive: at 32 reads, reuse cost 9.93 $\mu$s, whereas reconstructing the view each time cost 308.29 $\mu$s. With four reads and one write, converting a retained view to a mutable tree took 110.63 $\mu$s versus 99.03 $\mu$s for eager construction.

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig9_density_and_lazy_view.pdf}
\caption{Edit density and view reuse. Reconstructing a borrowed view repeatedly obscures the advantage of retaining it for the lifetime of the input.}
\label{fig:rq9}
\end{figure*}

**Deferring authentication across speculative branches.** Figure \ref{fig:rq7} separates the work of building a fork from the work of authenticating it. On the 256 KB input, decoding with SHA-256 took 278.24 $\mu$s versus 93.34 $\mu$s without immediate hashing. A warm incremental fork with SHA-256 took 7.61 $\mu$s, while `PlainHash` (which commits individual values for later redaction) took 13.91 $\mu$s; the noncryptographic hash serves as a timing control only. Across 64 speculative candidates, computing every root eagerly took 466.58 $\mu$s, whereas constructing all 64 candidates and computing only the single winning root took 31.92 $\mu$s (14.6$\times$ faster). When discarded branches never need independent commitments, deferred hashing turns speculative search into a structural-sharing workload rather than a hashing bottleneck.

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig7_hash_ablation.pdf}
\caption{Hashing costs for cold decoding, incremental updates, selective retrieval and speculative branches. The final panel varies the number of candidates that need an authenticated root.}
\label{fig:rq7}
\end{figure*}

# 5. Reading Only What You Are Allowed to See

Figure \ref{fig:rq2} compares `ProtoArc::select_hydrating` (under both `DecodeOptions::untrusted()` and `DecodeOptions::trusted()`) against conventional `prost` full decode-redact-encode and **zero-copy `buffa` view redaction (`buffa_view_redact`)** on a cold 256 KB record (100 keyed sections) across visible fractions $f \in \{1\%, 5\%, 10\%, 25\%, 50\%, 100\%\}$. All four arms include identical header fields (`demographics`, `version`, `tenant_id`) and identical timed boundaries from stored bytes through serialized wire output (`Vec<u8>`), verified to **0-byte discrepancy** at every point (1,969 B at 1\%, 9,461 B at 5\%, 18,826 B at 10\%, 46,921 B at 25\%, 93,746 B at 50\%, and 254,297 B at 100\%).

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig2_selective_hydration.pdf}
\caption{Selective reads of a cold 256 KB record. The four methods deliver the same projection. Read amplification divides the bytes fetched by the bytes disclosed.}
\label{fig:rq2}
\end{figure*}

At 1\% visibility, selective hydration fetched 2,106 bytes for 1,969 bytes of output. With verification it took 5.02 $\mu$s, compared with 12.77 $\mu$s for the borrowed view and 49.50 $\mu$s for full decoding. At 5\% visibility, the borrowed view was already faster than verified hydration (13.87 vs.\ 16.83 $\mu$s), and full decoding moved ahead between 10\% and 25\% visibility. Skipping hidden data continues to save storage traffic even after per-block traversal and digest verification erase the local CPU latency advantage.

**How physical block size and disclosure locality shift the crossover.** Figure \ref{fig:rq10} tests coarse leaf-block packing (4 KiB and 16 KiB blocks) under matched byte-identical wire output. At 25\% visibility, a 4 KiB block layout took 31.89 $\mu$s for contiguous sections and 57.98 $\mu$s for scattered sections; with 16 KiB blocks the corresponding times were 36.67 and 110.07 $\mu$s, while full decoding took approximately 53 $\mu$s in both cases. Larger blocks reduce lookup overhead but force a reader to fetch unrelated sections when access patterns are scattered---showing that disclosure locality is a first-order physical layout dimension.

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig10_merkle_cutoff.pdf}
\caption{Block size and locality at matched output. Solid lines represent contiguous selections. Dashed lines represent scattered selections of the same size.}
\label{fig:rq10}
\end{figure*}

# 6. Avoiding Redundant Work Downstream: Caches, Policy, and Subscriptions

## 6.1 Visibility-Scoped Caching & Multi-Tier Hierarchies

Figure \ref{fig:rq3} and Table \ref{tab:mutations} evaluate view-cache maintenance across $K \in \{1, 4, 16, 64\}$ **pairwise-distinct** 4-section visibility classes (`{c, c+7, c+19, c+37} mod 64`, with class 0 also authorized for `confidential`) on a 128 KB record over 64 mutations. Every arm maintains serialized `Vec<u8>` narrow 4-section views ($\approx 1.7$ KB each) verified byte-identical across arms. To separate representation hashing from syntactic path filtering, we compare four arms: (1) `version_keyed`, (2) `dependency_indexed_prost` (a static field-dependency index without hashing), (3) `visibility_treehash`, and (4) `indexed_visibility_treehash`.

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig3_invalidation_amplification.pdf}
\caption{Cache maintenance under edits with different visibility. The dependency index knows which fields were touched. Digest comparison can also detect when an edit leaves the visible value unchanged.}
\label{fig:rq3}
\end{figure*}

\begin{table}[t]
\centering
\scriptsize
\setlength{\tabcolsep}{2.5pt}
\resizebox{\columnwidth}{!}{%
\input{figures/table2_mutations.tex}
}
\caption{4-arm cache maintenance CPU ($\mu$s/op) and view re-encodings across 64 operations on a 128 KB record at $K=16$ and $K=64$.}
\label{tab:mutations}
\end{table}

**When a digest beats a dependency index.** For confidential edits at $K=64$, a local dependency index and its digest-checking counterpart each re-encoded 64 views, with the index costing 1.09 $\mu$s per operation versus 7.28 $\mu$s for digest checking. For idempotent re-ingestion, however, comparing visible content reduced re-encodings from 4,096 to 2,048. That saving matters when downstream work is expensive or a remote consumer reuses a cached result across versions; over a trusted local edit stream, the cheaper dependency index remains a strong baseline.

**Two-tier Memcached serving and production Twitter Cluster 52 replay.** Over loopback Memcached and ConnectRPC (Figure \ref{fig:rq4}, 2,000-op trace, 16 views of a 32 KB record), keying every view by version produced 806 L2 misses, while both the dependency index and visible-content digest cut misses to 197. The subtree cache recorded zero L2 misses but fetched 1,086,299 bytes versus 516,864 for the two view caches because a single request can touch many small blocks even when all are resident. To test production Zipfian key skew, deletes, and mixed TTLs, Figure \ref{fig:rq12} replays the first **1,000,000 operations** of Twitter Cache Trace Cluster 52 (`cluster52.sort.zst` [12]: 255,333 unique keys, 3,090 clients mapped to $K = 16$ visibility classes, 921,543 reads, 70,119 writes split 50\% confidential / 25\% idempotent / 25\% public, and 8,338 deletes) over a 2 MiB L1 + $\{8, 32, 128\}$ MiB L2 LRU+TTL hierarchy. At 128 MiB L2, `visibility_treehash` achieves the highest combined hit rate (**35.55\%** vs.\ 32.89\% `version_keyed` and 35.25\% `dependency_indexed`), while **`subtree_block_cache` cuts origin bandwidth by 20.5\%** (**788.9 MiB** vs.\ 991.7 MiB `version_keyed` and 956.9 MiB `dependency_indexed`) because untouched `PA3*` section blocks are shared across all 16 visibility classes.

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig4_l1_l2_hierarchy.pdf}
\caption{Two-tier caching and loopback RPC serving for 16 views of a 32 KB record. Cache misses, transferred bytes and local processing costs measure different aspects of reuse.}
\label{fig:rq4}
\end{figure*}

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig12_twitter_cluster52.pdf}
\caption{One million operations from Twitter Cluster 52 [12]. We replay the access pattern against synthetic structured values. The byte counts describe this adaptation of the trace.}
\label{fig:rq12}
\end{figure*}

## 6.2 Speculative Policy Enforcement

Admitting candidate state transitions `(before, after)` from untrusted peers or agents requires evaluating RBAC hierarchies and multi-field invariants before committing mutations. Figure \ref{fig:rq6} benchmarks **five arms** enforcing $R \in \{16, 64, 256\}$ stateful rules (`principal in Role` hierarchy across 67 roles, tenant immutability, billing balance/copay bounds, confidentiality flags, and `resource.sections[key].role_class` guards across all 64 clinical sections) using `cedar-policy 4.15.0` [4] on 256 KB records. All static `Actor`/`Role` entities (134 nodes) are pre-parsed once into a shared base `Entities` graph so per-edit `Entities` timing measures solely the dynamic `Record` entity update. All five arms pass the **$64 \times 8 = 512$-case Cartesian differential suite** with **100\% verdict and post-sequence v3 `TreeHash` parity**.

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig6_stateful_firewall.pdf}
\caption{Transition authorization. Reducing the number of entities and policies evaluated changes the baseline against which structural sharing should be measured.}
\label{fig:rq6}
\end{figure*}

At 256 rules and 256 KB, cloning and constructing the full entity set cost 431.46 $\mu$s per decision. Materializing only the needed entities reduced the median to 175.25 $\mu$s, and indexing policies brought it to 60.46 $\mu$s. With those optimizations in place, replacing cloning with a `ProtoArc` fork reduced the median to 48.50 $\mu$s and cut allocation churn from 33.01 to 17.16 MiB. The specialized field-path evaluator took 4.92 $\mu$s on the tested rules; its speed depends on compiling the restricted predicates directly, and the differential suite covers the fixture's cases rather than general Cedar language equivalence.

## 6.3 State Streaming, Cursors, and Synchronous Watchers

Figures \ref{fig:rq5} and \ref{fig:rq8} evaluate subscriber push, historical cursor replay, and synchronous predicate matching. With 256 subscribers over TCP loopback, selective push took 96.96 $\mu$s and delivered 5,120 bytes (159.83 $\mu$s with `FieldProof`s), compared with 10.79 ms and 1,310,720 bytes for broadcasting and filtering with Prost. For 256-block cursor replay, the Buffa cursor was faster (7.88 vs.\ 23.58 $\mu$s), while the ProtoArc cursor retained 9.0$\times$ less heap (7.72 vs.\ 69.16 MiB). For 1,024 watchers (64 distinct predicates replicated 16$\times$), a linear CEL scan took 8.65 ms per edit, an indexed `CelWatchSet` took 155 $\mu$s, and path-only `WatchSet` matching took 420 ns (answering the narrower question of which paths were touched). With 64 concurrent producer branches, the shared tree retained 1.92 MiB versus 16.79 MiB for Prost clones.

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig5_chain_stream.pdf}
\caption{Selective push and replay. Routing an edit directly to affected subscribers saves fan-out work. Efficiently scanning a retained history is a different workload.}
\label{fig:rq5}
\end{figure*}

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig8_watch_and_multimmit.pdf}
\caption{Subscription routing and independent producer branches. Path lookup, indexed predicate evaluation and full predicate scans provide different levels of filtering.}
\label{fig:rq8}
\end{figure*}

# 7. Evolving Representation Without Breaking Trust

## 7.1 Composing with Authenticated Storage (Commonware QMDB)

Figure \ref{fig:rq11} reports our Commonware QMDB (`commonware-storage 2026.11.0`) experiment on an in-memory runtime where candidates are built sequentially and retained concurrently. Panel (a) illustrates the engineering costs of several flat-state representations: for one edit across 64 forks of 1,024 keys, the compact `MerkleMap` with SHA-256 took 2.28 $\mu$s (versus 2.24 $\mu$s for QMDB MMR and 2.81 $\mu$s for MMB), while with eight edits it took 13.14 $\mu$s versus 5.15--5.86 $\mu$s for QMDB (the representations differ in key/value widths and hashing schedules, so Section 7.2 isolates map layout under identical inputs).

Panel (b) holds the edits fixed while growing unchanged structured data: each of 16 candidates edits two fields in each of eight distinct records drawn from 64 synthetic FHIR-shaped messages. Across actual wire sizes of 9.3, 33.5, and 64.1 KiB, the compact map with ProtoArc values took 146, 163, and 167 $\mu$s per candidate, and a **fixed-width QMDB index over ProtoArc digests** took 145, 161, and 168 $\mu$s---nearly flat as unchanged record size grew 7$\times$---whereas variable-width QMDB storing serialized records scaled linearly from 172--176 to 441 to 812--814 $\mu$s. At 64.1 KiB, the block store received 23.5 KiB of value blocks per candidate versus 512.6 KiB of serialized record data (excluding outer index persistence and durable disk I/O). Composing ProtoArc values beneath an existing authenticated database lets authenticated update cost become largely independent of unchanged payload size without replacing the storage engine.

\begin{figure*}[t]
\centering
\includegraphics[width=0.90\textwidth]{figures/fig11_commonware_qmdb.pdf}
\caption{Main RQ11 study, five repetitions. (a) Fork time for different state representations and hashing schedules. (b) Eight records edited per candidate with 16 candidates retained. The advantage of updating only affected subtrees grows as the unchanged portion of each record grows.}
\label{fig:rq11}
\end{figure*}

## 7.2 Same Commitment, Faster Physical Layout

A map branch can retain a general Protocol Buffer node and a separate table of children, even though both encode the same edges. We removed this duplication from the standalone 16-way radix map: each branch holds a 16-bit occupancy mask and a dense array of child pointers, while the encoder visits occupied slots in increasing field-number order and sees the exact same bucket as before. Each incoming edit computes its routing digest once, sorting by `(digest, key, seq)` to partition contiguous slices in-place, and direct bucket hashing avoids constructing a second node. The format, routing function, and proof verifier remain completely unchanged.

**Paired experiment.** We compiled the original map at `1ee408c` and the compact implementation at `d249c8a` (adding per-algorithm digest caching and typed nested-collection errors) into one optimized Rust binary. Both fork the same warm 1,024-entry parent using identical prebuilt string keys and 64-byte values across 64 retained candidates.

\begin{center}
\small
\setlength{\tabcolsep}{4pt}
\begin{tabular}{lrrr}
\toprule
 & \multicolumn{2}{c}{Time per fork ($\mu$s)} & Heap (KiB) \\
Edits / schedule & Original & Compact & Original / compact \\
\midrule
1 / SHA-256 & 3.953 & 2.226 & 524 / 71 \\
1 / deferred & 1.371 & 0.266 & 524 / 71 \\
8 / SHA-256 & 20.580 & 12.277 & 2,885 / 384 \\
8 / deferred & 8.323 & 2.610 & 2,885 / 384 \\
\bottomrule
\end{tabular}
\end{center}

Each cell reports the median of five process medians alternating execution order over 32 timed rounds after one warm-up. For eight edits with SHA-256, process medians ranged from 20.36 to 20.75 $\mu$s for the original and from 12.12 to 12.39 $\mu$s for the compact map: **retained heap fell by 86.7\% while latency fell by 40.3\%**, with even larger gains under deferred roots. Across 128 candidate maps and 512 successive batches with deletions, reinsertion, and duplicate keys (576 edits total), both implementations agreed bit-for-bit on SHA-256 and BLAKE3 roots, inclusion proofs, absence proofs, and deletion witnesses. Appendix A then demonstrates the complementary axis: explicitly evolving the *commitment rule itself* via a versioned profile (`PARC3` v1 $\to$ v2).

# 8. Security Boundaries, Limitations, and Related Work

**Scoped Observer & Leakage Model.** We do *not* assert a general information-flow or side-channel-freedom theorem. Consider a remote client or cache observer $\mathcal{O}_A$ authorized solely for visibility mask $M_A$, interacting over an RPC or shared L2 cache interface and observing `(disclosed_wire, view_etag, response_latency)`. Relative to version-keyed serving (which increments a visible version tag and invalidates $\mathcal{O}_A$'s cached entry on every hidden write $F \to F'$), keying ETags and L2 entries by the projected `RedactionMode::None` digest $h_A = \mathrm{TreeHash}(V(F, A))$ eliminates *logical version-bump and cache-miss notifications* whenever $V(F', A) = V(F, A)$. However, four leakage channels remain outside `protoarc` and require system-level controls: (1) *shared-resource timing and eviction* (CPU contention during concurrent hidden writes or capacity-driven L1/L2 evictions can still correlate with hidden write volume); (2) *authorized payload size and list cardinality* (compacted vs.\ positional list projection and variable string lengths reflect authorized content size); (3) *global-root `FieldProof` witnesses* (under `None`, inline sibling scalars appear in cleartext; under `PlainHash`, unsalted `0x11` `Stub` digests over low-entropy scalars permit dictionary guessing until salted `SaltedHash` commitments are used); and (4) *cumulative inference across sequential authorized queries*, which requires stateful disclosure accounting above the representation layer.

**Related Work & Limitations.** Zero-copy wire formats (`Cap'n Proto` [9], `FlatBuffers`, `buffa` [2]) optimize single-version wire reading; `protoarc` builds directly on `buffa`'s descriptor and `mmap` slab layer to add content-addressed multi-version sharing and selective cold hydration. Unlike untyped Prolly trees [10], `protoarc` commits directly to typed Protobuf Edition 2023 schemas [7] with automatic 4-ary chunked lists above 16 elements, serving as a verifiable storage and projection layer beneath policy and incremental-computation engines (`Cedar` [4], `OpenFGA` [11], Qune). The map experiment measures warm in-memory updates. Network latency, storage durability and larger data sets may change the tradeoffs.

# 9. Conclusion

The strongest reason to retain a field tree is repeated use of the same data. A small update can share most of its parent, a selective read can skip hidden subtrees, and a speculative branch can defer hashing until a consumer needs its root. A single read of a small message offers little opportunity to recover the cost of building the tree. Dense edits and scattered reads also narrow the advantage.

The compact map experiment separates two decisions. The commitment determines what a verifier must reconstruct. The in-memory layout determines what the writer must retain to produce it. Changing the latter reduced the heap cost of eight-key forks by 86.7\% without changing the observed roots or proofs. Larger maps, mixed read and write workloads, and the cost of durable indexing remain open measurements.

# References

\begin{footnotesize}
\setlength{\parskip}{0.9pt}
\noindent [1] Tokio Contributors. \emph{prost: A Protocol Buffers implementation for the Rust Language}, v0.14, 2025.

\noindent [2] Anthropic. \emph{buffa: Pure-Rust Protocol Buffers with zero-copy message views}, v0.9.2, 2026.

\noindent [3] J.\ Walonoski et al. ``Synthea: An approach, method, and software mechanism for generating synthetic patients and the synthetic electronic health care record,'' \emph{JAMIA}, 25(3):230--238, 2018; Google \emph{HL7 FHIR Protocol Buffers}.

\noindent [4] J.\ W.\ Cutler et al. ``Cedar: A New Language for Expressive, Fast, Safe, and Analyzable Authorization,'' \emph{OOPSLA}, 2024 (\texttt{cedar-policy} v4.15.0).

\noindent [5] B.\ Fitzpatrick. ``Distributed caching with Memcached,'' \emph{Linux Journal}, 2004(124), 2004.

\noindent [6] ConnectRPC Authors. \emph{connect-rust: Multi-protocol Connect, gRPC, and gRPC-Web runtime for Rust}, v0.10.0, 2026.

\noindent [7] Google. \emph{Protocol Buffers Edition 2023 Specification: Explicit Field Presence}, 2023.

\noindent [8] K.\ Montanez. \emph{Amazon Access Samples}, UCI Machine Learning Repository (Dataset 216), 2011.

\noindent [9] K.\ Varda. \emph{Cap'n Proto: Infinitely Fast Data Interchange}, 2014.

\noindent [10] DoltHub / Noms Authors. \emph{Prolly Trees: Probabilistic B-Trees for Content-Addressed Storage}, 2016.

\noindent [11] R.\ Pang et al. ``Zanzibar: Google's Consistent, Global Authorization System,'' \emph{USENIX ATC}, 2019; OpenFGA Project.

\noindent [12] J.\ Yang, Y.\ Yue, and K.\ V.\ Rashmi. ``A large scale analysis of hundreds of in-memory cache clusters at Twitter,'' \emph{OSDI}, 2020.
\end{footnotesize}

## Appendix A: Profile Evolution (`PARC3` v1 $\to$ `PARC3` v2)

Commitment format v3 separates a record's *logical Protobuf value* from its *commitment profile* (`PARC3` / `PATD`). To illustrate why explicit commitment profiles exist---and how they differ from commitment-preserving physical optimizations---we trace a single running example throughout this appendix: a 256-account `ChainState` message (`block_height = 1000`, `accounts = {"0x0001": Acc1, ..., "0x0100": Acc256}`) subjected to an identical 1-account mutation (`accounts["0x0001"].balance_gwei += 100`) or sibling-scalar mutation (`block_height = 1001`).

**1. What does `PARC3` v1 represent?** Under `PARC3` v1 (`MapScheme::Inline`, the v0.3 default), every `map<K, V>` field is serialized inline (`0x0F`) inside its parent `ProtoNode` body as a canonically sorted sequence of `(key, value_or_digest)` entries. For small, frequently read maps (e.g., $\le 16$ HTTP headers, tags, or metadata attributes), inline encoding is an intentional, minimal design: lookups require a single `BTreeMap::get` with zero extra `Arc` indirections, and committing the parent node requires only one hash pass over a compact contiguous buffer.

**2. Where does v1 break down?** Inline maps fail to isolate untouched map entries from mutations. In our 256-account `ChainState` example, updating `accounts["0x0001"].balance_gwei` shares the 255 untouched `AccountState` child subtrees by `Arc`, yet `NodeDraft` must clone the entire 256-entry `BTreeMap` and re-serialize and re-hash all 256 `(42 B address, 32 B digest)` pairs ($\approx 20\text{ KiB}$) inside the root `PA3M` body ($O(N)$ time and heap per fork). Worse, even a 1-scalar edit to `block_height` that touches *zero* accounts still re-hashes all 256 inline map entries because they live in the root's `body(N)` (`29.88 us` under SHA-256).

**3. What does `PARC3` v2 represent differently?** `PARC3` v2 (`PATD` v3 for single-algorithm cold descriptors and the C ABI) introduces `MapScheme::Radix16V1 { threshold: u32 }` (default `threshold = 16`). Maps with $\le 16$ entries remain inline (`0x0F`); maps exceeding `threshold` are promoted to an independently committed 16-way radix `MerkleMap` referenced in the parent `PA3M` body by a 34-byte `FieldKindTag::MapCollection = 0x12 || varint(len) || root[32]` entry under the dedicated domain tag `protoarc:v3:map:radix16:v1` (preserving legacy standalone `MerkleMap` roots under `protoarc:v3:collection`). Figure~\ref{fig:v1_v2_diag} contrasts the exact nodes copied and rehashed for the identical `accounts["0x0001"]` edit under both profiles.

\begin{figure*}[t]
\centering
\begin{tikzpicture}[
  node distance=3.8mm and 4.5mm,
  dirty/.style={draw=red!75!black, fill=red!10, rounded corners=2pt, font=\scriptsize\ttfamily, inner sep=2.5pt, align=center, thick},
  shared/.style={draw=green!50!black, fill=green!8, rounded corners=2pt, font=\scriptsize\ttfamily, inner sep=2.5pt, align=center},
  panel/.style={draw=black!35, dashed, rounded corners=3pt, inner sep=5pt},
  arr/.style={-{Stealth[length=3.5pt]}, semithick}
]
  % Left Panel: PARC3 v1 (Inline 0x0F)
  \node[dirty] (v1root) {\textbf{Root PA3M} (copied + rehashed)\\\texttt{block\_height=1000}\\\texttt{0x0F map[256]}: \textbf{ALL 256 entries}\\\textbf{cloned \& rehashed ($\approx$20 KiB)}};
  \node[dirty, below left=6mm and -4mm of v1root] (v1a1) {\texttt{Acc[0x0001]}\\(copied + rehashed)};
  \node[shared, below right=6mm and -4mm of v1root] (v1rest) {\texttt{Acc[0x0002..0x0100]}\\(255 subtrees shared)};
  \draw[arr, red!75!black] (v1root) -- (v1a1);
  \draw[arr, green!50!black] (v1root) -- (v1rest);
  \node[above=2mm of v1root, font=\footnotesize\bfseries] {(a) \texttt{PARC3} v1 (\texttt{MapScheme::Inline}, \texttt{0x0F}) — $O(N)$ rehash};

  % Right Panel: PARC3 v2 (Radix16V1 0x12)
  \node[dirty, right=18mm of v1root] (v2root) {\textbf{Root PA3M} (copied + rehashed)\\\texttt{block\_height=1000}\\\texttt{0x12 MapCollection(256, root)} (34 B)};
  \node[dirty, below=5.5mm of v2root] (v2b0) {\textbf{Radix Bucket L0} (16-way)\\1 slot updated, 15 shared};
  \node[dirty, below left=5.5mm and 0mm of v2b0] (v2b1) {\textbf{Bucket L1 $\to$ Leaf}\\\texttt{0x0001} $\to$ \texttt{Acc[0x0001]}};
  \node[shared, below right=5.5mm and 0mm of v2b0] (v2s) {\textbf{15/16 Sibling Buckets}\\shared by \texttt{Arc} (0 copy, 0 hash)};
  \draw[arr, red!75!black] (v2root) -- (v2b0);
  \draw[arr, red!75!black] (v2b0) -- (v2b1);
  \draw[arr, green!50!black] (v2b0) -- (v2s);
  \node[above=2mm of v2root, font=\footnotesize\bfseries] {(b) \texttt{PARC3} v2 (\texttt{MapScheme::Radix16V1}, \texttt{0x12}) — $O(\log_{16} N)$};
\end{tikzpicture}
\caption{\textbf{Running Example (\texttt{ChainState}, 256 accounts, identical 1-account edit):} Red nodes are copied and rehashed; green nodes are shared in $O(1)$ via \texttt{Arc}. Under \texttt{PARC3} v1 (a), all 256 inline map entries are cloned and rehashed in the root body (even on a sibling \texttt{block\_height} edit). Under \texttt{PARC3} v2 (b), the root commits a 34-byte \texttt{0x12} map root and only 2--3 radix buckets along the mutated key's path are rebuilt. Both trees emit byte-identical Protobuf wire payloads.}
\label{fig:v1_v2_diag}
\end{figure*}

**4. Why these design choices?**
- *Radix width 16 & threshold 16:* Width 16 keeps a 256-entry map at depth 2 (and a 64K-entry map at depth 4) while fitting a compact `u16` occupancy bitmap in one cache line; `threshold = 16` matches v3's `COLLECTION_THRESHOLD` so small maps avoid trie indirection.
- *Deterministic SHA-256 routing separated from commitment hashing:* `Radix16V1` fixes key nibble routing to SHA-256 (`keyed_map_radix_sha256`), decoupling trie topology from the commitment hasher. A single physical `MerkleMap` therefore produces and verifies both SHA-256 and BLAKE3 roots and inclusion/absence proofs (`verify_radix16_v1_inclusion_with` / `verify_radix16_v1_absence_with`).
- *Canonical collapse & reader enforcement:* Single-entry subtrees collapse to a `SingleLeaf`, and `decode_node_body_for_profile` rejects any 17-entry inline map (`0x0F`) or 16-entry `MapCollection` (`0x12`) under `threshold = 16`, guaranteeing that identical logical states always yield a unique canonical root regardless of insertion order, deletion, or threshold oscillation.
- *Read/write tradeoffs:* Point lookups on promoted maps add 1--3 `Arc` hops plus one SHA-256 key-routing digest compared to an inline `BTreeMap::get`, and full wire serialization collects entries in sorted key order; in exchange, forks and hashes drop from $O(N)$ to $O(\log_{16} N)$ (and sibling-scalar edits drop to $O(1)$).

**5. What does a commitment profile buy us?** A profile makes the boundary between *physical optimization* and *commitment evolution* explicit (Table~\ref{tab:evolution_axes}). Changing `MerkleMap` from its original `ProtoNode`-backed layout to the compact bitmap layout (Section 7.2) improved speed and heap **without changing any commitment root**. Moving from `PARC3` v1 to `PARC3` v2 **changes the commitment rule** for maps $> 16$ entries while preserving the exact logical Protobuf value (`0 B` wire discrepancy), existing v1 roots, and verification semantics. External protocols can pin either the algorithm set alone (`algorithm_set_digest`, invariant across v1 and v2) or the complete commitment configuration (`full_profile_digest`, `protoarc:v3:profile:full`), enabling explicit, reproducible migration between profiles without invalidating historical v1 data.

\begin{table}[t]
\centering
\caption{\textbf{Two orthogonal axes of evolution in ProtoArc.} Physical representation can evolve behind a fixed commitment (Section 7.2), or commitment rules can evolve explicitly via versioned profiles (Appendix A) while preserving logical Protobuf values.}
\label{tab:evolution_axes}
\scriptsize
\begin{tabular}{lccc}
\toprule
\textbf{Change} & \textbf{Logical} & \textbf{Commitment} & \textbf{Physical} \\
\midrule
Original $\to$ compact \texttt{MerkleMap} & Preserved & Preserved & Changed \\
Profile \texttt{PARC3} v1 $\to$ v2 map & Preserved & Changed & Changed \\
\bottomrule
\end{tabular}
\end{table}

\begin{figure*}[t]
\centering
\includegraphics[width=\textwidth]{figures/fig13_profile_v2_appendix.pdf}
\caption{\textbf{Appendix A (RQ12): Profile Evolution from \texttt{PARC3} v1 (\texttt{Inline 0x0F}) to \texttt{PARC3} v2 (\texttt{Radix16V1 0x12}).} Median per-fork / per-version latency (a) and incremental live heap across 64 concurrent forks or retained versions (b) for 256-account \texttt{ChainState} and 256 KiB 64-section FHIR records. Every arm passes 0-byte canonical Protobuf wire equivalence (\texttt{to\_wire\_compiled(v2) == to\_wire\_compiled(v1)}).}
\label{fig:profile_v2}
\end{figure*}

\begin{table*}[t]
\centering
\caption{\textbf{Appendix A (RQ12): \texttt{PARC3} v1 (\texttt{Inline 0x0F}) vs.\ \texttt{PARC3} v2 (\texttt{Radix16V1 0x12}).} Median per-fork / per-version latency and incremental live heap across 64 concurrent forks or retained versions (all arms verified for 0-byte canonical Protobuf wire equivalence).}
\label{tab:profile_v2}
\small
\begin{tabular}{lrrr}
\toprule
\textbf{Workload ($P=64$ forks or $V=64$ versions)} & \textbf{\texttt{PARC3} v1 (\texttt{0x0F})} & \textbf{\texttt{PARC3} v2 (\texttt{0x12})} & \textbf{v2 Improvement} \\
\midrule
\textbf{Chain256 Sibling Scalar} (\texttt{block\_height}, SHA-256) & 29.88\,$\mu$s (49.5\,KiB) & \textbf{0.607\,$\mu$s} (49.5\,KiB) & \textbf{49.2$\times$ faster} ($O(N)\!\to\!O(1)$) \\
\textbf{Chain256 1-Account Fork} ($U=1$, SHA-256) & 50.95\,$\mu$s (1,916\,KiB) & \textbf{3.93\,$\mu$s} (\textbf{159\,KiB}) & \textbf{13.0$\times$ faster, 12.1$\times$ less heap} \\
\textbf{Chain256 1-Account Fork} ($U=1$, Lazy) & 17.21\,$\mu$s (1,916\,KiB) & \textbf{1.06\,$\mu$s} (\textbf{159\,KiB}) & \textbf{16.2$\times$ faster, 12.1$\times$ less heap} \\
\textbf{Chain256 8-Account Fork} ($U=8$, SHA-256) & 57.31\,$\mu$s (2,259\,KiB) & \textbf{21.54\,$\mu$s} (\textbf{738\,KiB}) & \textbf{2.66$\times$ faster, 3.06$\times$ less heap} \\
\textbf{Chain256 8-Account Fork} ($U=8$, Lazy) & 17.26\,$\mu$s (2,259\,KiB) & \textbf{7.03\,$\mu$s} (\textbf{738\,KiB}) & \textbf{2.46$\times$ faster, 3.06$\times$ less heap} \\
\textbf{FHIR 256\,KiB Sibling Scalar} (\texttt{version}, SHA-256) & 8.42\,$\mu$s (482.1\,KiB) & \textbf{2.43\,$\mu$s} (482.1\,KiB) & \textbf{3.47$\times$ faster} \\
\textbf{FHIR 256\,KiB Nested Section} ($V=64$, SHA-256) & 13.60\,$\mu$s (947.6\,KiB) & \textbf{4.86\,$\mu$s} (\textbf{644.9\,KiB}) & \textbf{2.80$\times$ faster, 1.47$\times$ less heap} \\
\textbf{FHIR 256\,KiB Nested Section} ($V=64$, Lazy) & 4.68\,$\mu$s (486.7\,KiB) & \textbf{1.21\,$\mu$s} (\textbf{184.0\,KiB}) & \textbf{3.89$\times$ faster, 2.65$\times$ less heap} \\
\bottomrule
\end{tabular}
\end{table*}

Figure~\ref{fig:profile_v2} summarizes the head-to-head RQ12 comparison across identical logical Protobuf mutations with **0-byte wire discrepancy** verified across every fork and version: promoting maps $> 16$ entries under `PARC3` v2 eliminates the $O(N)$ inline-map rehash cliff (**49.2x faster** on `ChainState` sibling-scalar edits, **13.0x faster** and **12.1x less retained heap** on 1-account forks, and **2.80x--3.89x faster** on 64-section FHIR nested edits) while preserving complete wire compatibility and coexistence with `PARC3` v1.

## Appendix B: Experimental Methodology & Reproducibility

**B.1 Hardware and Software Environment.** All main-study trials ran via `bench/protoarc-paper-bench --require-clean-git` on an Apple M4 Max (16 logical CPUs, ARMv8 SHA2 hardware extensions, macOS aarch64, `rustc 1.100.0 --release`), pinned at clean `protoarc` commit `edfcda2` (`protoarc_git_dirty = false`) and superproject commit `4cd4be7` (`superproject_git_dirty = false`). Section 7.2 uses a separate single-binary paired experiment (`paper/compact-map/`) comparing `1ee408c` and `d249c8a`.

**B.2 Workload Construction and Data Provenance.** Longitudinal clinical records follow HL7 FHIR / Synthea [3] schemas (`PatientRecord` with demographics, billing, confidential notes, encounters, $\ge 20$ observations, and 64--100 keyed sections). Cache-hierarchy replay uses the first 1,000,000 operations of Twitter Cache Trace Cluster 52 (`cluster52.sort.zst` [12]: 255,333 unique keys, 3,090 clients mapped to $K=16$ visibility classes, 921,543 reads, 70,119 writes, 8,338 deletes). Stateful authorization exercises `cedar-policy 4.15.0` [4] over a 67-role RBAC hierarchy (modeled on UCI Amazon Access Samples [8]) and 64 guarded clinical sections. Blockchain streaming uses 256-account `ChainState` records with 4 storage slots per account; authenticated storage composition uses `commonware-storage 2026.11.0` (`fixed::Db` and `variable::Db`).

**B.3 Semantic Equivalence and Correctness Oracles.** Every trial records a three-state `OracleReport` (`passed`, `failed`, or `not_applicable`) counting strictly the assertions executed by that arm. Across 741 records, **732 pass (41,110 deduplicated assertions)**, **9 are `not_applicable`** (experimental non-cryptographic `xxh3_128` `AlgorithmId(200)` timing controls), and **0 fail**:

- *Versioning (RQ1, RQ9):* Mid-history and final states are cross-verified across four independent v3 hashers (`ProtoArc`, `ProstTree`, `BuffaTree`, `root_from_wire`).
- *Hydration, Caching & RPC (RQ2--RQ4, RQ10):* Every disclosed `Vec<u8>` wire payload is verified against reference `prost` projections for **0-byte wire discrepancy** and 4-hasher canonical v3 `TreeHash` equality across all $K$ visibility classes.
- *Streaming & Replay (RQ5):* Final 32-block and 256-block roots, all $K$ subscriber slot values, emitted `FieldProof`s (`verify_proof`), and `SlotCursor` histories are verified against `prost`.
- *Stateful Cedar Authorization (RQ6):* All 5 arms execute a **$64 \times 8 = 512$-case Cartesian differential suite** (`64/64` sections, `67/67` roles, `sec_002` wrong-role counterexample, and exact guarded-section refusal counts `6/6`, `30/30`, `64/64` at $R=16, 64, 256$) verifying 100\% verdict and post-sequence `TreeHash` parity (`2,056` checks per coordinate).
- *Profile Evolution (RQ12):* Every fork and version verifies 0-byte canonical wire parity (`to_wire_compiled(v2) == to_wire_compiled(v1)`).

**B.4 Measurement Boundaries and Allocation Accounting.** Timed regions hold input/output formats identical across competing arms (e.g., stored bytes to serialized `Vec<u8>` in RQ2/RQ10; prebuilt diffs to retained branches in RQ1/RQ11/RQ12). A custom `#[global_allocator]` (`PeakCountingAlloc`) records incremental retained live heap deltas, peak deltas, and cumulative allocation churn, excluding parent fixtures and prebuilt edits.

**B.5 Repetition, Dispersion and Statistical Limitations.** Outer independent repetitions are separated from workload coordinates ($n = 7$ for RQ1--RQ3, RQ6--RQ7; $n = 5$ for heavy $256\text{ KB}\times V{=}256$, RQ4--RQ5, RQ9--RQ12; $n = 3$ for 1M-op Twitter Cluster 52 replay). Prose, tables, and error bars report across-repetition **medians** and **interquartile ranges (IQR)**; RQ8 reports inner-loop `p50`/`p99`. All measurements run on a single macOS ARM64 host in-memory or over TCP loopback; durable disk I/O and WAN latency remain future work.

**B.6 Artifact Provenance and Reproduction.** The retained Qune Science evidence bundle (`paper/data/science_study_bundle.json`, `study_id = 27b54303-ff0c-515d-ad09-6b53220f6017`, 741 records) is generated by `protoarc-paper-bench --require-clean-git`. Executing `paper/reproduce_figures.ipynb` verifies `protoarc_git_dirty == False` and `superproject_git_dirty == False`, regenerates all 13 figures and LaTeX tables, and `paper/build.sh` compiles `protoarc.pdf`.

## Appendix C: Commitment Format v3 & Executable Specification Vectors

**Unified Node Grammar.** For every message node $N$, the persisted block is a 4-byte ASCII magic (`PA3M` under `RedactionMode::None`, `PH3M` under `RedactionMode::PlainHash`) followed by a single canonical minimal-LEB128 byte sequence $\mathrm{body}(N)$, and the node's `TreeHash` under pluggable `HasherAlg` $\mathcal{H}$ (`AlgorithmId = 1` SHA-256, `2` BLAKE3) is $\mathcal{H}(\mathrm{tag}_{\text{mode}} \,\|\, \mathrm{body}(N))$:

\begin{footnotesize}
\begin{equation*}
\begin{aligned}
\mathrm{tag}_{\text{None}} &= \texttt{"protoarc:v3:message"}, \\
\mathrm{tag}_{\text{PH}} &= \texttt{"protoarc:v3:ph:message"}, \\
\mathrm{body}(N) &= \mathrm{leb}(|N.\text{fields}|) \,\big\|\, \Big\|_{f \in \text{asc}} \big(\mathrm{leb}(f) \,\|\, \kappa(v_f) \,\|\, \mathrm{enc}_{\text{mode}}(v_f)\big) \\
&\quad \big\|\, \mathrm{leb}(|N.U|) \,\big\|\, \Big\|_{u \in N.U} \big(\mathrm{leb}(u.\text{num}) \,\|\, u.\text{wt}_8 \,\|\, \mathrm{enc}_u(u)\big).
\end{aligned}
\end{equation*}
\end{footnotesize}

\noindent Non-minimal varints, trailing bytes, out-of-order field numbers, and legacy v2 `PAB3` blocks are refused on decode. Each `FieldKindTag` $\kappa(v) \in \{\texttt{0x01}\dots\texttt{0x12}\}$ disambiguates types with zero cross-type collisions: `0x01`--`0x02` (`Int32`/`Int64` zigzag), `0x03`--`0x04` (`Uint32`/`Uint64` LEB128), `0x05`--`0x08` (`Fixed32`/`Fixed64`/`Sfixed32`/`Sfixed64` LE, including exact IEEE-754 float/double bit patterns distinguishing `+0.0` from `-0.0` and distinct `NaN` payloads), `0x09` (`Bool`), `0x0A` (`Enum` zigzag), `0x0B` (`Bytes` via `protoarc:v3:bytes`), `0x0C` (`String` via `protoarc:v3:string`), `0x0D` (`Message` as $\mathrm{alg}_8 \,\|\, h_{\text{child}}$), `0x0E` (inline `Repeated` $\le 16$ items), `0x0F` (inline sorted `Map`), `0x10` (4-ary `ListCollection` $> 16$ items under `protoarc:v3:collection:root`), `0x11` (`Stub` in `PlainHash` mode), and `0x12` (`MapCollection` in `PARC3` v2 `MapScheme::Radix16V1` under `protoarc:v3:map:radix16:v1`).

**Executable v3 Specification Vectors.** Prior to running any benchmark trial, `protoarc-paper-bench` executes seven normative v3 vectors (`src/spec_vectors.rs`, 25 assertions): (V1) empty `PA3M` block `PA3M\x00\x00` matching $\mathrm{SHA256}(\texttt{"protoarc:v3:message\textbackslash x00\textbackslash x00"})$ and deterministic refusal of legacy v2 `PAB3` magic; (V2) normative 2-field unified LEB128 message `{1: int32(7), 2: "0123456789abcdef"}` matching digest `270688feb8686876...`; (V3) IEEE-754 `+0.0` vs.\ `-0.0` digest separation; (V4) `COLLECTION_THRESHOLD` transition from 16 inline `int32`s (`0x0E`, `376207c0...`) to 17-element 4-ary Merkle list collection (`0x10`, `c0cc8d9a...`); (V5) `Hot`/`Cold` `PA3M` dehydration invariance on 32 KB FHIR records; (V6) `PlainHash` (`PH3M`) canonical-root preservation across 4-section redaction and sibling-scalar hiding in `FieldProof`; and (V7) 4-way cross-codec digest parity across `ProtoArc`, `BuffaTree`, `ProstTree`, and one-pass tree-free `root_from_wire` (plus BLAKE3 `AlgorithmId = 2`).

