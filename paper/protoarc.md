---
title: "\\textbf{ProtoArc: Verifiable Structural Sharing for Versioned Protocol Buffers}"
date: "\\small December 2026"
documentclass: article
classoption:
  - twocolumn
  - 10pt
geometry:
  - margin=0.57in
  - columnsep=0.21in
header-includes:
  - \usepackage[T1]{fontenc}
  - \usepackage{lmodern}
  - \usepackage{microtype}
  - \usepackage{booktabs}
  - \usepackage{graphicx}
  - \usepackage{amsmath,amssymb}
  - \usepackage{xcolor}
  - \usepackage[font=small,labelfont=bf,skip=2.5pt]{caption}
  - \usepackage{tikz}
  - \usetikzlibrary{positioning,arrows.meta,calc}
  - \AtBeginDocument{\author{Brian Retford\\{\normalsize Quneiform / Studio81}\\[3pt]{\footnotesize\textcolor{black!50}{Gemini (Google DeepMind)\enspace\textbullet\enspace ChatGPT (OpenAI)}}}}
  - \makeatletter
  - \renewcommand\section{\@startsection{section}{1}{\z@}{-1.35ex \@plus -0.25ex \@minus -0.15ex}{0.4ex \@plus 0.1ex}{\normalfont\normalsize\bfseries}}
  - \renewcommand\subsection{\@startsection{subsection}{2}{\z@}{-1.0ex \@plus -0.2ex \@minus -0.1ex}{0.25ex \@plus 0.1ex}{\normalfont\small\bfseries}}
  - \makeatother
  - \setcounter{topnumber}{2}
  - \setcounter{dbltopnumber}{1}
  - \renewcommand{\topfraction}{0.88}
  - \renewcommand{\dbltopfraction}{0.88}
  - \renewcommand{\textfraction}{0.10}
  - \renewcommand{\floatpagefraction}{0.80}
  - \setlength{\textfloatsep}{5.5pt plus 1.5pt minus 1.5pt}
  - \setlength{\dbltextfloatsep}{5.5pt plus 1.5pt minus 1.5pt}
  - \setlength{\intextsep}{5.5pt plus 1.5pt minus 1.5pt}
  - \setlength{\parskip}{0.5pt}
  - \setlength{\parindent}{0.85em}
  - \sloppy
abstract: |
  Conventional wisdom assumes that breaking a Protocol Buffer into an immutable, content-addressed Merkle field tree is far too expensive for hot runtime paths. We show the opposite: verifiable structural sharing is dramatically cheaper than expected---and once structured state is retained, forked, or selectively read, it beats unauthenticated flat codecs (\texttt{buffa}) and directly improves existing systems. Across five-process alternating-order evaluations, lazy zero-copy views match raw \texttt{buffa} on one-shot reads (0.17 $\mu$s on 180 B, 6.58 $\mu$s on 256 KB), while retaining 256 versions of a 256 KB record cuts live heap by 117$\times$ (67.3 MiB to 591 KiB) and deferred fork latency by 12$\times$ (1.03 $\mu$s vs.\ 12.4 $\mu$s)---with even eager SHA-256 commits (8.74 $\mu$s) outperforming unauthenticated \texttt{buffa} cloning, while cleanly isolating the tax over hand-rolled unauthenticated \texttt{Arc} COW (0.145 $\mu$s). Composing ProtoArc with AWS Cedar improves materialized speculative authorization by 1.46$\times$ latency and 5.8$\times$ churn; composing it beneath Commonware QMDB cuts written bytes by 20.4$\times$ and retained heap by 73$\times$ as record size grows. We also characterize the exact boundaries where flat codecs, overlays, or non-authenticated stores still win.
---

\suppressfloats[t]

# 1. Introduction

Protocol Buffer libraries such as `buffa` [1] (zero-copy views) and `prost` [2] optimize stateless wire serialization: decode one message, inspect or mutate it, and discard it. Modern stateful services---verifiable blockchain state machines, speculative execution/MEV engines, policy-enforcing gateways, autonomous agent runtimes, and TEE-backed services---invert that access pattern. They retain multiple versions or speculative branches of large structured records and expose differently authorized or cryptographically verifiable slices to downstream consumers.

Under flat codecs, retaining $V$ versions or serving partial views scales with **total message size $O(|M|)$** rather than **change or disclosure size $O(|\Delta|)$**. Engineers routinely avoid persistent Merkle trees on hot paths out of fear that pointer chasing, reference counting, and cryptographic hashing will dwarf flat-struct performance.

We present `protoarc` (commitment format v3), a synchronous Rust library that represents a Protocol Buffer message as a lazy wire buffer that promotes on first write into an immutable, content-addressed field tree. Our central finding is that **verifiable structural sharing is far cheaper than expected and directly improves existing systems**:

- **Zero read-only penalty:** `LazyProtoArc` keeps incoming messages as raw wire bytes and serves zero-copy `buffa` views (0.17 $\mu$s on 180 B, 6.58 $\mu$s on 256 KB, 0 KiB heap), promoting to a tree only when a write occurs.
- **Faster than unauthenticated cloning:** Retaining 256 versions of a 256 KB record takes 1.03 $\mu$s per version and 591 KiB heap deferred (**12$\times$ faster, 117$\times$ smaller** than `buffa.clone()`), and even eager SHA-256 (8.74 $\mu$s) beats unauthenticated cloning (12.4 $\mu$s).
- **Improves real downstream systems:** When speculative branches must be materialized, `ProtoArc::fork` beats indexed `buffa.clone()` + AWS Cedar by **1.46$\times$ latency** and **5.8$\times$ churn**; beneath Commonware QMDB, it keeps structured block commits flat at 25.5 KiB/block (**20.4$\times$ fewer written bytes, 73$\times$ less heap**).
- **Clear, measured boundaries:** Under uniform random edits across 64 sections, deferred `ProtoArc` crosses `buffa` cloning past the $\sqrt{N}=8$ birthday-paradox threshold (12--20% density); read-only pre-checks remain faster via a zero-clone overlay (12.2 $\mu$s); and wide reads ($>10\%$) over RAM stay faster on `buffa` views.

\begin{figure}[t]
\centering
\begin{tikzpicture}[
  node distance=3.4mm and 5.0mm,
  box/.style={draw=black!75, rounded corners=2pt, font=\scriptsize, inner sep=2.2pt, align=center},
  shared/.style={draw=teal!70!black, fill=teal!6, rounded corners=2pt, font=\scriptsize, inner sep=2.2pt, align=center},
  hot/.style={-{Stealth[length=3.6pt]}, semithick},
  cold/.style={-{Stealth[length=3.6pt]}, dashed, semithick}
]
  \node[box] (r1) {\textbf{Branch $A$}\\root $h_A$};
  \node[box, right=9.2mm of r1] (r2) {\textbf{Branch $B$}\\root $h_B$};
  \node[box, below left=5.8mm and -4mm of r1] (w1) {Subtree $\alpha$\\(prior path)};
  \node[shared, below=6.0mm of $(r1)!0.5!(r2)$] (sh) {\textbf{Shared Subtrees}\\(\texttt{Arc}, digest $h_S$)};
  \node[box, below right=5.8mm and -4mm of r2] (w2) {Subtree $\beta$\\(mutated path)};
  \draw[hot] (r1) -- (w1);
  \draw[hot] (r1) -- node[left, font=\tiny] {Hot} (sh);
  \draw[cold] (r2) -- node[right, font=\tiny] {Cold($h_S$)} (sh);
  \draw[hot] (r2) -- (w2);
\end{tikzpicture}
\caption{Divergent branches share unchanged subtrees by \texttt{Arc}. Dehydrating a resident subtree to its digest \texttt{Cold($h_S$)} leaves ancestor v3 commitments bit-for-bit invariant.}
\label{fig:cow}
\end{figure}

\begin{figure}[b]
\centering
\includegraphics[width=\columnwidth]{figures/fig1_versions.pdf}
\caption{Retained heap across $V=1\text{--}256$ versions of a 256\,KB record (5-process medians). Structural sharing cuts heap 117$\times$ vs.\ \texttt{buffa} while isolating the schema-generic Merkle overhead over hand-rolled \texttt{Arc} COW.}
\label{fig:hero}
\end{figure}

# 2. How ProtoArc Works

`protoarc` separates three concerns that monolithic codecs and crypto state tries conflate: a message's *logical Protobuf value* (canonical wire bytes interoperable with `buffa` and `prost`), its *commitment profile* (`PARC3`, fixing how values hash to digests---e.g., v1 inline maps vs.\ v2 promoted 16-way radix maps, Appendix A), and its *physical memory layout* (which can evolve without changing any root).

**Lazy wire ingest and promote-on-write.** A `LazyProtoArc` wraps raw wire bytes (`Bytes`, $O(1)$ clone) without allocating a tree. Read-only callers borrow a zero-copy `buffa::MessageView` directly from the retained buffer, and tree-free `root_hash_sha256` computes canonical v3 digests in one streaming pass over wire bytes. On the first write, `fork_compiled` promotes the buffer into an immutable `ProtoArc` field tree; every subsequent fork shares untouched subtrees in $O(1)$ via `Arc` (Listing 1).

\begin{figure}[t]
\centering
\fbox{\parbox{0.96\columnwidth}{\scriptsize\ttfamily
\textbf{// 1. Zero-copy read path (0\,B heap; matches raw buffa)}\\
let mut msg = LazyProtoArc::from\_wire\_bytes(wire);\\
\{\\
\ \ let v = msg.decode\_view::<PatientRecordView>()?.unwrap();\\
\ \ if v.version == expected \{ return Ok(()); \}\\
\}\\[1.5pt]
\textbf{// 2. Promote on first write; fork 64 speculative branches}\\
let mut best = None;\\
for diff in candidates \{\\
\ \ let branch = msg.fork\_compiled(\&schema, \&diff)?;\\
\ \ if score(\&branch) > best\_score \{ best = Some(branch); \}\\
\}\\[1.5pt]
\textbf{// 3. Pay SHA-256 only once, for the winning branch}\\
let root = best.unwrap().as\_arc().unwrap().root\_hash(\&sha)?;
}}
\vspace{2pt}
\noindent{\small\textbf{Listing 1:} Real \texttt{protoarc} crossover lifecycle: read-only paths stay on zero-copy \texttt{buffa} views; mutations promote once and share subtrees; hashing defers until commitment.}
\end{figure}

**Immutable field trees and Hot/Cold invariance.** Each `ProtoNode` holds fields sorted by Protobuf field number, preserves unknown wire tags, distinguishes explicit presence from omission [5], and caches computed `TreeHash` digests lazily in an algorithm-indexed `OnceLock`. Repeated fields exceeding 16 elements automatically promote to a 4-ary Merkle list (leaf width 16), bounding updates to $O(\log_4 N)$. Child references are either resident (`Hot(Arc)`) or content-addressed digests (`Cold(TreeHash)`) backed by a `BlockStore` (e.g., disk, object store, or untrusted host DRAM outside a TEE). Because every child enters its parent's canonical hash body solely via its `(alg_id, 32B digest)` pair, dehydrating `Hot` to `Cold` leaves every ancestor digest bit-for-bit identical (Figure \ref{fig:cow}).

**Two redaction modes.** Selective disclosure faces a direct trade-off: `RedactionMode::None` omits unselected fields so mutations to hidden paths leave a consumer's projected view digest unchanged (enabling visibility-scoped caching), whereas `RedactionMode::PlainHash` replaces omitted fields with value-digest stubs so the redacted tree preserves the exact unredacted root for third-party cryptographic verification.

# 3. Core Costs & Random-Edit Crossovers

**Methodology.** All results come from our clean-room, alternating-order benchmark suite (`bench/protoarc-eval`), compiled in release mode (`rustc 1.100.0`) on an Apple M4 Max (ARMv8 SHA2). Each measurement executes an untimed warmup round followed by 16 alternating-order rounds across **5 independent OS processes** (6 rounds for QMDB); we report the median of process medians and plot `[min..max]` ranges. Before timing, every experiment asserts strict cross-backend canonical Protobuf wire and v3 SHA-256/BLAKE3 root parity. Heap deltas are recorded by a thin `GlobalAlloc` meter counting exact requested bytes. We use `buffa` as our primary flat-codec baseline throughout (`prost` is included in Table \ref{tab:core} as a secondary reference).

\begin{table}[t]
\centering
\caption{Single-shot reads (Exp 1a) and $V=256$ retained versions of a 256\,KB synthetic FHIR-shaped record under precomputed 3-field nested edits (Exp 1b, \texttt{PARC3} v1; 5-process medians).}
\label{tab:core}
\scriptsize
\setlength{\tabcolsep}{2.5pt}
\begin{tabular}{@{}lrrrr@{}}
\toprule
\textbf{Arm} & \textbf{180\,B} & \textbf{256\,KB} & \textbf{$V{=}256$ Fork} & \textbf{$V{=}256$ Heap} \\
\midrule
\texttt{buffa} (View / Clone) & 0.169\,$\mu$s & 6.55\,$\mu$s & 12.37\,$\mu$s & 67.3\,MiB \\
\texttt{prost} (Dec / Clone) & 0.403\,$\mu$s & 27.05\,$\mu$s & 11.92\,$\mu$s & 66.3\,MiB \\
Root-COW (\texttt{Arc<Buffa>}) & --- & --- & 12.12\,$\mu$s & 67.3\,MiB \\
Manual \texttt{Arc}-COW (Unauth.) & --- & --- & \textbf{0.145\,$\mu$s} & \textbf{88.9\,KiB} \\
\textbf{LazyProtoArc (View)} & \textbf{0.173\,$\mu$s} & \textbf{6.58\,$\mu$s} & --- & \textbf{0.0\,KiB} \\
\textbf{ProtoArc (Deferred)} & 1.379\,$\mu$s & 52.37\,$\mu$s & \textbf{1.03\,$\mu$s} & \textbf{591\,KiB} \\
\textbf{ProtoArc (SHA-256)} & --- & --- & \textbf{8.74\,$\mu$s} & \textbf{1.09\,MiB} \\
\bottomrule
\end{tabular}
\end{table}

**Single-shot reads, retained history, and the exact cost of verifiability.** Table \ref{tab:core} and Figure \ref{fig:hero} evaluate a 256 KB synthetic FHIR-shaped clinical record [3]. `LazyProtoArc` eliminates the read-only penalty completely (0.173 vs.\ 0.169 $\mu$s on 180 B; 6.58 vs.\ 6.55 $\mu$s on 256 KB; 0 KiB heap). Across 256 retained versions, deferred `ProtoArc` takes 1.03 $\mu$s and 591 KiB (**12$\times$ faster, 117$\times$ smaller** than `buffa.clone()`), and even **eager SHA-256** (8.74 $\mu$s, 1.09 MiB) beats unauthenticated cloning (12.37 $\mu$s). Comparing against a hand-rolled, unauthenticated `Manual Arc-COW` struct (0.145 $\mu$s, 88.9 KiB) cleanly isolates the exact tax of schema-generic verifiable `ProtoNode` trees (`~0.88` $\mu$s and `502` KiB across 256 versions).

**Where is the real crossover? Uniform random edits.** To avoid synthetic prefix locality, Figure \ref{fig:density} sweeps $k \in \{1, 2, 4, 8, 16, 32, 48, 64\}$ uniform random edits per version drawn with replacement across all 64 sections ($V=16$), hitting the birthday-paradox regime at $\sqrt{64}=8$:

1. *Eager SHA-256 vs.\ `buffa` cloning:* `PARC3` v2 (`Radix16V1`, Appendix A) with SHA-256 (4.35--9.46 $\mu$s) beats unauthenticated `buffa` cloning (10.4--10.6 $\mu$s) up to $k=4$ random edits ($\approx 6\%$), crossing between $k=4$ and $k=8$.
2. *Deferred `ProtoArc` vs.\ `buffa` cloning:* `v2` deferred (1.25--6.86 $\mu$s) beats cloning past $\sqrt{N}=8$, crossing between $k=8$ (12.5%) and $k=16$ (13.1 vs.\ 10.5--11.3 $\mu$s).
3. *Profile v2 vs.\ Profile v1:* `v2` (`Radix16V1`) beats `v1` (`Inline`) by up to **3.7$\times$** at $k=1\text{--}8$, then crosses `v1` at $k \approx 12\text{--}16$ as uniform random edits saturate the 16 level-0 radix buckets ($16(1 - (15/16)^{16}) \approx 10.3$ buckets rebuilt per fork). Retained heap never crosses (**88$\times$ smaller at $k=1$**, **15$\times$ at $k=8$**, **2.7$\times$ at $k=64$**).

\begin{figure}[t]
\centering
\includegraphics[width=\columnwidth]{figures/fig2_random_crossover.pdf}
\caption{Uniform random-edit crossover across 64 sections (256\,KB, $V=16$, 5-process medians $\pm$ range). Deferred \texttt{ProtoArc} beats \texttt{buffa} cloning past $\sqrt{N}=8$ and crosses between $k=8$ and $k=16$; heap stays 2.7--88$\times$ smaller.}
\label{fig:density}
\end{figure}

\begin{figure}[b]
\centering
\includegraphics[width=\columnwidth]{figures/fig3_speculative64.pdf}
\caption{64 speculative branches off a committed 256\,KB base. Deferring SHA-256 until only the winning branch commits yields a 12.1$\times$ speedup on scalar edits and 2.5$\times$ on nested section edits vs.\ eager hashing, beating 64 \texttt{buffa} clones on both.}
\label{fig:spec}
\end{figure}

**Deferred hashing in speculative search.** When a runtime (such as a block builder or MEV simulator) explores 64 candidate transitions and commits only one winner (Figure \ref{fig:spec}), deferring `root_hash` avoids hashing the 63 discarded branches: total latency drops from 460.9 $\mu$s to 38.2 $\mu$s (**12.1$\times$ faster**, 89 KiB heap) on scalar edits, and from 766.1 $\mu$s to 307.0 $\mu$s (**2.5$\times$ faster**, 526 KiB) on nested section edits---outperforming 64 unauthenticated `buffa` clones (773--841 $\mu$s, 16.8 MiB) on both.

# 4. Selective Cold Disclosure

Figure \ref{fig:cold} evaluates reading an authorized fraction $f \in \{1\%, 5\%, 10\%, 25\%, 50\%, 100\%\}$ of a cold-stored 256 KB, 100-section record into byte-identical serialized Protobuf output (0-byte discrepancy verified at every point). Both byte counters and timers include `ProtoArc::from_cold` (fetching and decoding the 4.4 KB `PARC3` v1 root block).

At 1% visibility (1,970 B disclosed), `ProtoArc` fetches 6,754 B (3.43$\times$ read amplification) versus 255,001 B (129$\times$) for full-record `buffa` decoding---**37.8$\times$ less storage traffic** (**17.2$\times$** less at 5%, **10.2$\times$** less at 10%, **4.6$\times$** less at 25%).

\begin{figure}[t]
\centering
\includegraphics[width=\columnwidth]{figures/fig4_selective_cold.pdf}
\caption{Root-inclusive cold read amplification on a 256\,KB, 100-section record (0-byte wire discrepancy). Skipping hidden subtrees cuts fetched bytes by 37.8$\times$ at 1\% visibility.}
\label{fig:cold}
\end{figure}

**Honest in-RAM CPU boundary.** Because our block store is an in-memory `HashMap` (0 ns I/O), our CPU timing reflects pure block-reassembly cost without storage or network latency. Even at 1% visibility, verified `ProtoArc` hydration (26.0 $\mu$s) lags an L2-resident zero-copy `buffa` view (11.5--12.5 $\mu$s). At 100% visibility, reassembling 804 small per-node blocks in RAM costs 393 $\mu$s (274 $\mu$s trusted) versus 44--50 $\mu$s over a contiguous wire buffer. Selective hydration pays off over real I/O tiers (disk, WAN, or untrusted host DRAM outside a TEE); callers reading $>10\%$ of an already-resident record should serve raw wire bytes via `buffa`.

# 5. Improving Existing Systems

**Speculative authorization with AWS Cedar.** Figure \ref{fig:cedar} benchmarks `cedar-policy` 4.16.0 [4] over a 256 KB record with 64 guarded clinical sections (64 edits, 32 allowed / 32 refused, 100% verdict parity; all `PolicySet`s cached; policies inspect both `sec_role` and the **mutated post-state `sec_rev`**). Materializing a candidate via `buffa.clone()` with full Cedar `Entities` costs 306.6 $\mu$s per edit (77.3 MiB churn); minimal entities + indexed policy buckets drop this to 26.6 $\mu$s (16.8 MiB live, 18.6 MiB churn). Swapping `buffa.clone()` for `ProtoArc::fork` cuts materialized decision latency further to **18.2 $\mu$s** (**1.46$\times$ faster**), reduces retained heap **38.2$\times$** (451 KiB), and cuts churn **5.8$\times$** (3.2 MiB). Crucially, our zero-clone `buffa` overlay control (`*`, no materialized post-state) takes **12.2 $\mu$s** (1.8 MiB churn): simple read-only pre-checks should use an overlay, while `ProtoArc` wins whenever downstream rules, rollback, or retention require a materialized candidate branch.

\begin{figure}[t]
\centering
\includegraphics[width=\columnwidth]{figures/fig5_cedar.pdf}
\caption{AWS Cedar 4.16.0 authorization (256\,KB, 64 guarded sections, post-state \texttt{sec\_rev} policy). For materialized candidates, \texttt{ProtoArc::fork} beats indexed \texttt{buffa.clone()} by 1.46$\times$ latency and 5.8$\times$ churn; read-only pre-checks without materialization (\texttt{Overlay*}) take 12.2\,$\mu$s.}
\label{fig:cedar}
\end{figure}

**Authenticated crypto storage with Commonware QMDB.** Authenticated databases such as Commonware QMDB (`2026.11.0`) authenticate flat key-value logs efficiently for blockchain/ABCI state, but storing whole serialized Protobuf records forces every small field edit to rewrite and re-hash the entire blob. Figure \ref{fig:qmdb} evaluates 16 concurrent candidate blocks, each applying 8 distinct 2-field edits across **64 truly distinct** structured records (zero cross-record deduplication) as actual wire size grows from 11.2 to 65.1 KiB.

\begin{figure}[b]
\centering
\includegraphics[width=\columnwidth]{figures/fig6_qmdb.pdf}
\caption{Composing \texttt{ProtoArc} beneath Commonware QMDB (\texttt{fixed::Db} indexing 32\,B roots) vs.\ flat \texttt{variable::Db + Buffa} (\texttt{prost} within 0.4\%) across 64 distinct records. Written bytes and heap stay flat; *latency reflects in-memory \texttt{PA3M} block storage.}
\label{fig:qmdb}
\end{figure}

Composing `ProtoArc` beneath `QMDB fixed::Db` (indexing 32-byte `TreeHash` roots while writing only modified `PA3M` blocks) keeps retained heap flat (484--626 KiB) and total written bytes flat at **25.5 KiB/block** (including 64 B per `fixed::Db` index entry), while `QMDB variable::Db + Buffa` scales linearly to **34.7 MiB** heap and **521.4 KiB/block** written (**73$\times$ less heap, 20.4$\times$ fewer written bytes** at 65.1 KiB). Block commit latency stays flat at **171 $\to$ 177 $\mu$s** vs.\ **825 $\mu$s** (**4.7$\times$**), though we note that `PA3M` blocks write to an in-memory `ShardedBlockStore` while `variable::Db` exercises QMDB's paged journal; durable small-block compaction remains future work.

# 6. Same Commitment, Faster Physical Layout

Separating commitment rules from physical layout allows major optimizations without breaking existing roots or proofs---critical for verifiable protocols whose on-chain roots cannot change. In our standalone 16-way radix `MerkleMap`, each branch originally retained both a general `ProtoNode` and a separate child table. Replacing that duplication with a 16-bit occupancy bitmap, dense child pointers, and single-pass routing-digest sorting keeps the wire encoding, routing function, and proof verifier completely unchanged.

In an independent paired binary compiling both layouts side-by-side (`paper/compact-map/`, 5 OS processes $\times$ 32 alternating rounds over 64 retained forks of a 1,024-key map), both layouts agreed bit-for-bit on SHA-256 and BLAKE3 roots, inclusion proofs, absence proofs, and deletion witnesses across 576 edits while cutting retained heap by **86.7%** and fork latency by **40.3%** (Table \ref{tab:compact}). Appendix A demonstrates the complementary axis: explicitly evolving the commitment rule itself via versioned profiles.

\begin{table}[t]
\centering
\caption{Paired physical-layout experiment (\texttt{paper/compact-map/}, 64 forks of 1,024 keys, 5-process medians). Both layouts emit bit-for-bit identical SHA-256 and BLAKE3 roots and proofs.}
\label{tab:compact}
\scriptsize
\setlength{\tabcolsep}{3.4pt}
\begin{tabular}{@{}lrrr@{}}
\toprule
\textbf{Edits / sched.} & \textbf{Orig ($\mu$s)} & \textbf{Cmp ($\mu$s)} & \textbf{Heap (Orig / Cmp)} \\
\midrule
1 / SHA-256 & 3.953 & \textbf{2.226} & 524 / \textbf{71\,KiB} \\
1 / deferred & 1.371 & \textbf{0.266} & 524 / \textbf{71\,KiB} \\
8 / SHA-256 & 20.580 & \textbf{12.277} & 2,885 / \textbf{384\,KiB} \\
8 / deferred & 8.323 & \textbf{2.610} & 2,885 / \textbf{384\,KiB} \\
\bottomrule
\end{tabular}
\end{table}

# 7. Boundaries, Operational Limits & Related Work

**When simpler approaches win.** (1) *Dense random rewrites* touching $>12\text{--}20\%$ of a record per version (deferred) or $>6\%$ (eager SHA-256), where flat `buffa` cloning wins latency; (2) *read-only pre-checks* without candidate materialization, where a zero-clone overlay wins; and (3) *wide reads ($>10\%$)* over already-resident RAM, where `buffa` views avoid block reassembly.

**Operational & validity limits.** Four caveats bound these results: (1) *block-store GC/compaction*---reclaiming unreferenced `PA3M` blocks from discarded forks without write amplification is unimplemented; (2) *`FieldDiff` ergonomics*---Exp 1b--5 precompute field-number diffs outside the timer (production callers want generated typed mutators); (3) *hardware/concurrency*---all runs are single-threaded on Apple M4 Max (256 KB fits in L2; fast ARMv8 SHA2; multi-thread `Arc` contention and x86 LLC misses remain unmeasured); and (4) *scoped security*---timing/cache contention, payload length/cardinality, `None` sibling scalars, unsalted `PlainHash` stubs, and sequential inference remain outside the representation layer.

**Related work.** Zero-copy wire formats (`buffa` [1], `Cap'n Proto` [6], `FlatBuffers`) optimize single-version reads; `protoarc` builds atop `buffa` for multi-version sharing and cold hydration. Persistent HAMTs [7] and COW B-trees (LMDB [11]) provide unauthenticated structural sharing without typed wire commitments. Crypto state structures---Ethereum's MPT and Verkle trees [8], IPLD/DAG-PB [9], Cosmos IAVL, and untyped Prolly trees [10]---commit to raw byte maps or custom DAGs rather than typed Protobuf Edition 2023 schemas [5]. Raw CSVs (`paper/data/run-{1..5}.csv`, `paper/compact-map/run-{1..5}.csv`), plotting scripts (`paper/plot_figures.py`), and a standalone micro-reproduction suite (`bench/reproduction/`) ship in the public repository.

# 8. Conclusion

Verifiable structural sharing over Protocol Buffers is far cheaper than assumed. By keeping read-only paths on zero-copy `buffa` views (`LazyProtoArc`), promoting on first write, and deferring hashing until commitment, `protoarc` matches `buffa` on one-shot reads, beats cloning by an order of magnitude on retained versions, and directly improves materialized Cedar enforcement and QMDB state storage---while exposing crisp boundaries where flat codecs, overlays, or custom COW structs win.

# References

\begin{scriptsize}
\setlength{\parskip}{0.35pt}
\noindent [1] Anthropic. \emph{buffa: Pure-Rust Protocol Buffers with zero-copy views}, v0.9.2, 2026.
[2] Tokio Contributors. \emph{prost: A Protocol Buffers implementation for Rust}, v0.14, 2025.
[3] J.\ Walonoski et al. ``Synthea,'' \emph{JAMIA}, 25(3), 2018; Google \emph{HL7 FHIR Protobuf}.
[4] J.\ W.\ Cutler et al. ``Cedar,'' \emph{OOPSLA}, 2024 (\texttt{cedar-policy} v4.16.0).
[5] Google. \emph{Protobuf Edition 2023: Explicit Field Presence}, 2023.
[6] K.\ Varda. \emph{Cap'n Proto}, 2014.
[7] P.\ Bagwell. ``Ideal Hash Trees,'' EPFL Tech.\ Rep., 2001; C.\ Okasaki, \emph{Purely Functional Data Structures}, 1998.
[8] G.\ Wood. \emph{Ethereum Yellow Paper} (MPT), 2014; J.\ Kuszmaul, \emph{Verkle Trees}, 2019.
[9] Protocol Labs. \emph{IPLD Data Model \& DAG-PB Specification}, 2021.
[10] DoltHub / Noms. \emph{Prolly Trees}, 2016.
[11] H.\ Chu. \emph{LMDB}, 2011.
\end{scriptsize}

\twocolumn[{
\noindent{\large\bfseries Appendix A: Commitment Profiles (\texttt{PARC3} v1 $\to$ v2)}
\vspace{6pt}
\begin{center}
\begin{tikzpicture}[
  dirty/.style={draw=red!75!black, fill=red!10, rounded corners=2pt, font=\scriptsize, inner sep=2.2pt, align=center, semithick},
  shared/.style={draw=teal!65!black, fill=teal!9, rounded corners=2pt, font=\scriptsize, inner sep=2.2pt, align=center},
  slotr/.style={draw=red!75!black, fill=red!35, minimum width=3.1mm, minimum height=3.0mm, inner sep=0pt},
  slotg/.style={draw=teal!65!black, fill=teal!22, minimum width=3.1mm, minimum height=3.0mm, inner sep=0pt},
  arr/.style={-{Stealth[length=3.4pt]}, semithick}
]
  % ===== Left Panel: PARC3 v1 =====
  \node[font=\footnotesize\bfseries] (v1t) at (0, 1.52) {(a) \texttt{PARC3} v1 (\texttt{Inline}) --- \textcolor{red!75!black}{20\,KiB hashed (43.8\,$\mu$s)}};
  \node[dirty, minimum width=72mm, minimum height=14.5mm] (v1root) at (0, 0.50) {};
  \node[font=\scriptsize, anchor=north] at (0, 1.18) {\textbf{Root Node} (\texttt{block\_height=1000}, inline \texttt{map[256]})};
  \foreach \i in {0,...,15} {
    \node[slotr] at (-2.78 + \i*0.37, 0.56) {};
  }
  \node[font=\tiny\bfseries, text=red!80!black] at (0, 0.10) {ALL 256 inline (key, 32\,B digest) entries cloned \& rehashed};
  \node[dirty] (v1a1) at (-2.1, -0.92) {\texttt{Acc[0x0001]}\\(rehashed)};
  \node[shared] (v1rest) at (1.55, -0.92) {\texttt{Acc[0x0002..0x0100]}\\(255 subtrees shared by \texttt{Arc})};
  \draw[arr, red!75!black] (-2.1, -0.23) -- (v1a1.north);
  \draw[arr, teal!65!black] (1.55, -0.23) -- (v1rest.north);

  % ===== Right Panel: PARC3 v2 =====
  \node[font=\footnotesize\bfseries] (v2t) at (8.75, 1.52) {(b) \texttt{PARC3} v2 (\texttt{Radix16}) --- \textcolor{teal!70!black}{1.2\,KiB (4.2\,$\mu$s, 10.4$\times$)}};
  \node[dirty, minimum width=52mm] (v2root) at (8.75, 0.90) {\textbf{Root} (34\,B \texttt{0x12 MapCollection} stub)};
  % 16-way radix bar: 1 red slot, 15 green shared slots
  \node[slotr] (s0) at (5.97, -0.04) {};
  \foreach \i in {1,...,15} {
    \node[slotg] (s\i) at (5.97 + \i*0.37, -0.04) {};
  }
  \draw[arr, red!75!black] (v2root.south) -- (8.75, 0.48) -- (5.97, 0.48) -- (s0.north);
  \node[font=\tiny, anchor=west] at (6.22, 0.25) {\textbf{Radix L0 (16 slots):} \textcolor{red!75!black}{1 updated}, \textcolor{teal!70!black}{15 shared (0 hash)}};
  \node[dirty] (v2leaf) at (6.70, -0.92) {\textbf{L1 $\to$ \texttt{Acc[0x0001]}}\\only 1 path rehashed};
  \node[shared] (v2sh) at (10.45, -0.92) {\textbf{15/16 Sibling Subtrees}\\untouched (0 copy, 0 hash)};
  \draw[arr, red!75!black] (s0.south) -- (v2leaf.north west);
  \draw[arr, teal!65!black] (s8.south) -- (v2sh.north);
\end{tikzpicture}
\par\vspace{3pt}
\begin{minipage}{0.96\textwidth}
\small\textbf{Figure 8: Running Example (\texttt{ChainState}, 256 accounts, identical 1-account edit):} Red nodes are copied and rehashed; green nodes are shared in $O(1)$ via \texttt{Arc}. Both profiles emit byte-identical canonical Protobuf wire payloads.
\end{minipage}
\end{center}
\vspace{6pt}
}]

Commitment format v3 separates a record's *logical Protobuf value* from its *commitment profile* (`PARC3` / `PATD`). Lazy construction (`LazyProtoArc`) and deferred hashing are *not* profile switches: they are in-memory execution choices that yield bit-for-bit identical digests under any profile. A profile switches only normative rules that determine digest bytes---hash algorithms, redaction mode, chunking thresholds, and map commitment scheme. We trace one running example throughout: a 256-account `ChainState` (`block_height = 1000`, `accounts = {"0x0001": Acc1, ..., "0x0100": Acc256}`) subjected to an identical 1-account balance update or sibling-scalar `block_height` update.

**1. What does `PARC3` v1 represent?** Under `PARC3` v1 (`MapScheme::Inline`, the v0.3 default), every `map<K, V>` field is serialized inline (`0x0F`) inside its parent `ProtoNode` body as a canonically sorted list of `(key, value_or_digest)` entries. For small, frequently read maps ($\le 16$ headers or tags), inline encoding is minimal and fast: point lookups need one `BTreeMap::get` with zero extra `Arc` hops, and committing the parent takes one hash pass over a contiguous buffer.

**2. Where does v1 break down?** Inline maps fail to isolate untouched entries from mutations. In our 256-account `ChainState`, updating `accounts["0x0001"]` shares the 255 untouched `AccountState` subtrees by `Arc`, yet the root must clone the 256-entry map and re-hash all 256 `(address, 32 B digest)` pairs ($\approx 20$ KiB) on every fork ($O(N)$ time and heap). Worse, even a sibling-scalar edit to `block_height` that touches *zero* accounts re-hashes all 256 inline map entries (28.81 $\mu$s under SHA-256).

**3. What does `PARC3` v2 represent differently?** `PARC3` v2 (`PATD` v3 for single-algorithm cold descriptors and the C ABI) adds `MapScheme::Radix16V1 { threshold: 16 }`. Maps with $\le 16$ entries remain inline (`0x0F`); maps exceeding `threshold` promote to an independently committed 16-way radix `MerkleMap` referenced in the parent body by a 34-byte `0x12 || varint(len) || root[32]` entry under the dedicated domain tag `protoarc:v3:map:radix16:v1`. Figure 8 contrasts the exact nodes copied and rehashed for the identical 1-account edit under both profiles.

\begin{table}[t]
\centering
\caption{Exp 6 (\texttt{ChainState}, 256 accounts, 5-process medians): \texttt{PARC3} v1 (\texttt{Inline}) vs.\ \texttt{PARC3} v2 (\texttt{Radix16V1}), verified for 0-byte canonical Protobuf wire parity.}
\label{tab:v1v2}
\scriptsize
\setlength{\tabcolsep}{3.0pt}
\begin{tabular}{@{}lrrr@{}}
\toprule
\textbf{Operation (64 forks)} & \textbf{v1 Inline} & \textbf{v2 Radix16} & \textbf{v2 Effect} \\
\midrule
Sibling scalar (SHA-256) & 28.81\,$\mu$s & \textbf{0.68\,$\mu$s} & \textbf{42.4$\times$ faster} \\
1-acct fork (SHA-256) & 43.78\,$\mu$s & \textbf{4.22\,$\mu$s} & \textbf{10.4$\times$ faster} \\
1-acct fork (deferred) & 13.58\,$\mu$s & \textbf{1.05\,$\mu$s} & \textbf{12.9$\times$ faster} \\
1-acct heap (64 forks) & 1,916\,KiB & \textbf{158\,KiB} & \textbf{12.1$\times$ smaller} \\
8-acct fork (SHA-256) & 52.70\,$\mu$s & \textbf{20.53\,$\mu$s} & \textbf{2.57$\times$ faster} \\
8-acct heap (64 forks) & 2,259\,KiB & \textbf{734\,KiB} & \textbf{3.08$\times$ smaller} \\
\midrule
Point \texttt{get} lookup & \textbf{0.058\,$\mu$s} & 0.126\,$\mu$s & $+68$\,ns \\
Full \texttt{to\_wire} (113\,KiB) & \textbf{116.6\,$\mu$s} & 138.2\,$\mu$s & $+18.5\%$ \\
\bottomrule
\end{tabular}
\end{table}

**4. Why these design choices?**

- *Radix width 16 \& threshold 16:* Width 16 keeps a 256-entry map at depth 2 (64K at depth 4) while fitting a `u16` occupancy mask in one cache line; `threshold = 16` matches v3's list threshold so small maps avoid indirection.
- *SHA-256 routing decoupled from commitment hashing:* `Radix16V1` fixes key-nibble routing to SHA-256, decoupling trie topology from the commitment hasher so one physical `MerkleMap` produces and verifies both SHA-256 and BLAKE3 roots and proofs while decorrelating physical position from semantic key grouping.
- *Canonical collapse \& reader enforcement:* Single-entry subtrees collapse to a leaf, and profile-aware decoding rejects any 17-entry inline map (`0x0F`) or 16-entry `MapCollection` (`0x12`) under `threshold = 16`, guaranteeing a unique canonical root regardless of insertion order, deletion, or threshold oscillation.
- *Read/write tradeoffs:* As Table \ref{tab:v1v2} measures directly, promoted maps add +68 ns to point lookups (0.058 $\to$ 0.126 $\mu$s) and +18.5% to full wire encoding (116.6 $\to$ 138.2 $\mu$s) in exchange for **42.4$\times$** faster sibling-scalar updates and **10.4$\times$** faster / **12.1$\times$** smaller 1-account forks.

**5. What does a profile buy us?** Explicit profiles separate *physical optimization* (Section 6: Original $\to$ compact `MerkleMap`, logical value preserved, commitment preserved, physical layout changed) from *commitment evolution* (`PARC3` v1 $\to$ v2: logical value preserved with 0-byte wire discrepancy, commitment and layout changed). External protocols can pin either the algorithm set alone (`algorithm_set_digest`, invariant across v1 and v2) or the full configuration (`full_profile_digest`), enabling reproducible migration without invalidating historical v1 data.
