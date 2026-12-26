# ProtoArc Standalone Paper Benchmark Suite

Zero-external-harness benchmark suite covering the CPU cases evaluated in the ProtoArc paper across the five operational profiles (plain buffa, flat PFD1, versioned COW, committed epoch, and witnessable eager):

1. **Incremental encoding** (`ehrql_k16`, `ehrql_k256`, `ehrql_k4096`): single-key prescription updates on longitudinal clinical records.
2. **Speculative branching** (`abci_multimmit_p16..p4096`, `abci_state_1mib..100mib_p16`, `abci_state_100mib_p16_sizepreserving`): parallel retained forks with all-branch reference validation outside the timed loop.
3. **Retained historical cuts** (`retained_cuts_c256`): incremental heap and latency for retaining 256 divergent cuts.
4. **32-audience selective disclosure** (`disclosure_a32`): 32 distinct masks with proof wire serialization byte counting.
5. **Simulated 3-tier TRE shard cache hierarchy** (`tre_shard_3tier_n16k`): equalized 192 B L1 query-slice cache over 16,384 synthetic patient records.

## Usage

```bash
# Fast 2-case smoke check (default)
cargo run --release

# Full 75 CPU conditions (15 cases x 5 profiles x n=10 isolated processes)
cargo run --release -- \
  --cases cases/all_15_cases.json \
  --profile all \
  --reps 10 \
  --jsonl cpu_all75_p10.jsonl

# Simulated 3-tier TRE shard cache hierarchy (n=10 isolated processes)
cargo run --release -- \
  --cases cases/cache_3tier_case.json \
  --profile all \
  --reps 10 \
  --jsonl tre_3tier_p10.jsonl

# Single profile via TOML config
cargo run --release -- \
  --config configs/witnessable_eager.toml \
  --cases cases/all_15_cases.json \
  --case ehrql_k4096 \
  --reps 3
```

When `--reps > 1` or multiple profiles or cases are requested, the runner spawns an isolated child process per run so peak RSS and live heap are measured cleanly without cross-run allocator pollution.
