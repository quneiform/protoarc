# protoarc-sim

Deterministic in-process simulation harness, guard-drop canaries, and randomized differential state-machine tests for ProtoArc storage providers, arenas, and tree invariants.

## Usage

```bash
cargo test -p protoarc-sim
```

See the [ProtoArc README](../../README.md) and [proofs/tla/README.md](../../proofs/tla/README.md) for the verified safety models checked alongside these simulations.
