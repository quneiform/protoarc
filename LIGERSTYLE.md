# LIGERSTYLE

**Kind:** taste. A finding against it is a suggestion or a question.

How we like work to be built: a lightweight, less dogmatic take on [TigerBeetle's TigerStyle](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md), adapted to ProtoArc.

These are leanings a reviewer weighs, not rules. A plan or a diff that departs from one, with a reason, is fine; the evaluation notes how the work sits against them.

## What we value

In this order, when they pull against each other:

1. **Correct.** The code does what its criteria say, fails visibly when it can't, and its state is deterministic and reproducible from its inputs and commitments.
2. **Legible.** A reader new to the code can follow it: names carry their meaning, the shape of the data says what is possible, and the why is written where it isn't obvious.
3. **Small.** Few dependencies, few concepts, little code for what it does. Less to read is less to get wrong.
4. **Fast enough.** Performance is designed in where the criteria name it (a budget, a bound, zero-copy sharing), and measured, not guessed.

## Leanings

**Data and state**
- **Immutability first.** Prefer a new value to a changed one, the way a copy-on-write tree or `FieldDiff` is a new value. Keep mutable state local, and avoid sharing it across calls or threads.
- **State in content-addressed values.** State the system relies on lives in typed, hash-committed nodes and slabs, not in hidden globals or side files. A cache is fine when it can be rebuilt from committed bytes and keyed by `TreeHash`.
- **Make wrong states hard to write.** Prefer types, enums, and projected views (`NodeView`, `SharedUtf8`) that rule out impossible or unverified states over checks scattered through the code.

**Safety**
- **Stated limits.** Loops, queues, buffers, recursion depths, frame sizes, and caches have a bound you can name. Assert it where it helps.
- **Assertions and sim/guard checks where they pay.** Assert preconditions, postconditions, and invariants so programmer errors surface immediately. Deterministic simulation canaries (`protoarc-sim` / `protoarc-rule`) and RAII drop-guard / churn-leak checks are a desirable testing modality for state-machine and resource-heavy code, though not required everywhere.
- **Errors in the open.** A failure is a typed error the caller sees. Nothing quietly substitutes a default, swallows an error, or falls back to a different path without saying so.
- **Simple control flow.** Recursion has a known bound. Prefer straight-line code and explicit state machines to clever control flow.
- **Zero `unsafe` where possible.** Pure-Rust crates (`protoarc-rule`, `protoarc-wire`, `protoarc-codec`, `protoarc-build`, `protoarc-cel`) enforce `#![forbid(unsafe_code)]`; confine `unsafe` strictly to `mmap` slabs and C-ABI FFI boundaries.

**Legibility**
- **Context in names.** Names carry units and qualifiers (`timeout_ms`, `bytes_max`), put the most significant word first, and spell words out.
- **Short functions.** Short enough to read in one sitting, without a fixed line count.
- **Comments say why.** The code says what; a comment says why, or what isn't obvious.
- **One way to do a thing.** Reuse the existing codec, descriptor helper, or tree primitive before adding a second way.
- **n > 1.** A cross-cutting abstraction is shaped against more than one real case before its design settles.

**Dependencies**
- **Few, pinned, with reasons.** Add a dependency when it earns its place, say why in the plan or the review, and pin it. A few lines of our own often do for small things (e.g. zero-`serde` streaming codecs).
- **Imports at the top.** No dynamic imports outside an explicit plugin boundary.

**Finishing**
- **Finished when it lands.** Land work done, rather than with a plan to tidy it later. If something must wait, it is a follow-up with an owner, not a comment.
- **Tested through the consumer.** The test observes what the consumer observes; checks on internals guard it.
- **Benchmarks driven by established systems.** Where performance matters, prefer benchmarks anchored to established systems, real protocols, or recorded external workloads over purely synthetic micro-benchmarks (desirable where budgets/bounds apply, not required everywhere).

## Where we are lighter than TigerStyle

TigerStyle asks for static allocation, a minimum assertion density, a 70-line function limit, and zero dependencies. We take the intent of each (bounded memory, checked invariants, short functions, few dependencies) as a leaning to weigh, not a rule to meet.
