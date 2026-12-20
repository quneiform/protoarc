// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut seeds: u64 = 200;
    let mut start: u64 = 0;
    let mut canaries = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--seeds" => {
                i += 1;
                seeds = args[i].parse().expect("integer after --seeds");
            }
            "--seed" => {
                i += 1;
                start = args[i].parse().expect("integer after --seed");
                seeds = 1;
            }
            "--canaries" => canaries = true,
            other => panic!("unknown flag `{other}` (use --seeds N | --seed S | --canaries)"),
        }
        i += 1;
    }

    let t0 = Instant::now();
    protoarc_sim::run_seeds(start, seeds)
        .unwrap_or_else(|(s, err)| panic!("protoarc-sim failed at seed {s}: {err}"));
    println!(
        "protoarc-sim: {seeds} seed(s) from {start} passed in {:.2?}",
        t0.elapsed()
    );

    if canaries {
        let t1 = Instant::now();
        protoarc_sim::run_all_canaries(start, seeds)
            .unwrap_or_else(|err| panic!("canary sweep failed: {err}"));
        println!(
            "protoarc-sim: all 8 canaries caught across all {seeds} seed(s) from {start} in {:.2?}",
            t1.elapsed()
        );
    }
}
