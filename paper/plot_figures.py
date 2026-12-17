#!/usr/bin/env python3
"""Generate all 1:1 native-scale vector PDF figures from the 5 independent OS process CSVs."""
import csv
import glob
import statistics
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

PAPER_DIR = Path(__file__).resolve().parent
DATA_DIR = PAPER_DIR / "data"
FIG_DIR = PAPER_DIR / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)

# 1:1 native physical typography matching 10pt Times (mathptmx) 2-column article (\columnwidth = 3.40in)
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 8.5,
    "axes.titlesize": 9.0,
    "axes.labelsize": 8.5,
    "legend.fontsize": 7.4,
    "xtick.labelsize": 7.8,
    "ytick.labelsize": 7.8,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.alpha": 0.25,
    "grid.linestyle": "--",
    "pdf.fonttype": 42,
})

files = sorted(glob.glob(str(DATA_DIR / "run-*.csv")))
assert len(files) == 5, f"Expected 5 process CSVs in {DATA_DIR}, found {len(files)}"

# proc_meds[(exp, coord, arm)] -> list of 5 per-process medians: (us, live_b, churn_b, fetch_b, write_b, out_b)
proc_meds = defaultdict(list)
for path in files:
    by_key = defaultdict(list)
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            key = (row["exp"], row["coord"], row["arm"])
            by_key[key].append((
                float(row["ns_per_op"]) / 1e3,
                int(row["live_bytes"]),
                int(row["churn_bytes"]),
                int(row["bytes_fetched"]),
                int(row["bytes_written"]),
                int(row["bytes_disclosed"]),
            ))
    for key, vals in by_key.items():
        proc_meds[key].append(tuple(statistics.median(v[i] for v in vals) for i in range(6)))

def stat(exp, coord, arm):
    ps = proc_meds[(exp, coord, arm)]
    us = [x[0] for x in ps]
    med = statistics.median(us)
    return {
        "us": med,
        "us_lo": med - min(us),
        "us_hi": max(us) - med,
        "live_kib": statistics.median(x[1] for x in ps) / 1024.0,
        "live_mib": statistics.median(x[1] for x in ps) / (1024.0 * 1024.0),
        "churn_mib": statistics.median(x[2] for x in ps) / (1024.0 * 1024.0),
        "fetch_b": statistics.median(x[3] for x in ps),
        "write_kib": statistics.median(x[4] for x in ps) / 1024.0,
        "out_b": statistics.median(x[5] for x in ps),
    }

C_RED = "#c0392b"
C_ORG = "#d35400"
C_BRN = "#7f5539"
C_BLU = "#1f618d"
C_CYN = "#148f77"
C_GRN = "#229954"
C_PUR = "#7d3c98"

# --- Figure 2 (Page 1 Hero): Retained Live Heap vs. Version Count (256 KB, V=1..256) ---
fig, ax = plt.subplots(figsize=(3.40, 1.92), dpi=300)
vs = [1, 4, 16, 64, 256]
for arm, label, col, mk, ls, lw in [
    ("prost_clone", "Prost / Buffa / Root-COW", C_RED, "o", "-", 1.9),
    ("protoarc_sha256", "ProtoArc (Eager SHA-256)", C_BLU, "s", "--", 1.7),
    ("protoarc_deferred", "ProtoArc (Deferred Hash)", C_CYN, "^", "-", 1.9),
]:
    ys = [stat("exp1b_versioned", f"256KB_V{v}", arm)["live_mib"] for v in vs]
    ax.plot(vs, ys, label=label, color=col, marker=mk, linestyle=ls, linewidth=lw, markersize=4.5)

ax.set_xscale("log", base=2)
ax.set_yscale("log")
ax.set_xticks(vs)
ax.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
ax.set_xlabel("Retained Versions $V$ (256 KB Record)")
ax.set_ylabel("Retained Heap (MiB, log)")
ax.annotate(
    "115$\\times$ less heap\n(66.3 MiB $\\to$ 591 KiB)",
    xy=(256, stat("exp1b_versioned", "256KB_V256", "protoarc_deferred")["live_mib"]),
    xytext=(23, 1.05),
    fontsize=7.1,
    fontweight="bold",
    color=C_CYN,
    arrowprops=dict(arrowstyle="->", color=C_CYN, lw=1.0),
)
ax.legend(loc="upper left", frameon=True, framealpha=0.92)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig1_versions.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 3: Uniform Random-Edit Birthday-Paradox Crossover (64 Sections, V=16) ---
fig, ax = plt.subplots(figsize=(3.40, 1.98), dpi=300)
ks = [1, 2, 4, 8, 16, 32, 48, 64]
for arm, label, col, mk, ls in [
    ("prost_clone", "Prost / Buffa Clone", C_RED, "o", "-"),
    ("v1_deferred", "ProtoArc v1 (Inline, Def.)", C_ORG, "D", "--"),
    ("v2_deferred", "ProtoArc v2 (Radix16, Def.)", C_CYN, "^", "-"),
    ("v2_sha256", "ProtoArc v2 (SHA-256)", C_BLU, "s", "-"),
]:
    ys = [stat("exp1c_density", f"k{k:02d}_of_64", arm)["us"] for k in ks]
    yerr = np.vstack([
        [stat("exp1c_density", f"k{k:02d}_of_64", arm)["us_lo"] for k in ks],
        [stat("exp1c_density", f"k{k:02d}_of_64", arm)["us_hi"] for k in ks],
    ])
    ax.errorbar(ks, ys, yerr=yerr, label=label, color=col, marker=mk, linestyle=ls, linewidth=1.6, markersize=4.2, capsize=1.8)

ax.axvline(8, color="gray", linestyle=":", linewidth=1.0)
ax.text(8.4, 1.55, "$\\sqrt{N}=8$", fontsize=7.3, color="#555555")
ax.set_xscale("log", base=2)
ax.set_yscale("log")
ax.set_xticks([1, 2, 4, 8, 16, 32, 64])
ax.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
ax.set_xlabel("Uniform Random Edits per Version $k$ (of 64)")
ax.set_ylabel("Per-Version Latency ($\\mu$s, log)")
ax.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=6.9)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig2_random_crossover.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 4: 64 Speculative Branches (Scalar & Nested Section) ---
fig, ax = plt.subplots(figsize=(3.40, 1.90), dpi=300)
arms_s = [
    ("commit_0_of_64", "0/64\nHash"),
    ("commit_1_of_64", "1/64\nWin"),
    ("commit_8_of_64", "8/64\nHash"),
    ("commit_64_of_64", "64/64\nEager"),
    ("prost_64_clones", "64 Prost\nClones"),
]
x = np.arange(len(arms_s))
w = 0.36
sc_vals = [stat("exp2_speculative64", "scalar", a)["us"] for a, _ in arms_s]
ns_vals = [stat("exp2_speculative64", "nested_sec", a)["us"] for a, _ in arms_s]
ax.bar(x - w/2, sc_vals, width=w, color=C_CYN, label="Top-Level Scalar")
ax.bar(x + w/2, ns_vals, width=w, color=C_BLU, label="Nested Section")
ax.set_yscale("log")
ax.set_ylim(15, 1600)
ax.set_xticks(x)
ax.set_xticklabels([l for _, l in arms_s], fontsize=7.4)
ax.set_ylabel("Total Latency for 64 Forks ($\\mu$s, log)")
ax.annotate("12$\\times$", xy=(1 - w/2, sc_vals[1]), xytext=(1 - w/2, sc_vals[1] * 1.35), ha="center", fontsize=7.4, fontweight="bold", color=C_CYN)
ax.legend(loc="upper left", frameon=True, framealpha=0.92)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig3_speculative64.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 5: Root-Inclusive Cold Read Amplification (256 KB, 100 Sections) ---
fig, ax = plt.subplots(figsize=(3.40, 1.90), dpi=300)
pcts = [1, 5, 10, 25, 50, 100]
base_amp = [stat("exp3_selective_cold", f"{p}pct", "prost_full_redact")["fetch_b"] / stat("exp3_selective_cold", f"{p}pct", "prost_full_redact")["out_b"] for p in pcts]
pa_amp = [stat("exp3_selective_cold", f"{p}pct", "protoarc_untrusted")["fetch_b"] / stat("exp3_selective_cold", f"{p}pct", "protoarc_untrusted")["out_b"] for p in pcts]
ax.plot(pcts, base_amp, label="Full Wire Fetch (Prost / Buffa)", color=C_RED, marker="o", linewidth=1.8, markersize=4.5)
ax.plot(pcts, pa_amp, label="ProtoArc Cold (Root-Inclusive)", color=C_BLU, marker="s", linewidth=1.8, markersize=4.5)
ax.axhline(1.0, color="gray", linestyle=":", linewidth=1.0, label="Ideal 1.0$\\times$")
ax.set_yscale("log")
ax.set_xlabel("Authorized Visible Fraction (%)")
ax.set_ylabel("Read Amp. (Fetched / Disclosed)")
ax.annotate(
    "37.8$\\times$ less traffic\n(6.8 vs. 255 KB)",
    xy=(1, pa_amp[0]),
    xytext=(18, 12),
    fontsize=7.4,
    fontweight="bold",
    color=C_BLU,
    arrowprops=dict(arrowstyle="->", color=C_BLU, lw=1.0),
)
ax.legend(loc="upper right", frameon=True, framealpha=0.92)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig4_selective_cold.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 6: AWS Cedar 4.16.0 Speculative Enforcement (256 KB, 64 Guarded Sections) ---
fig, ax = plt.subplots(figsize=(3.40, 1.88), dpi=300)
c_arms = [
    ("cedar_clone_full", "Cedar Clone\nFull Entities", C_RED),
    ("cedar_clone_indexed", "Cedar Clone\nIndexed+Min", C_ORG),
    ("protoarc_plus_cedar", "ProtoArc Fork\n+ Cedar", C_BLU),
]
x_c = np.arange(len(c_arms))
vals_c = [stat("exp4_cedar", "256KB_64sec", a)["us"] for a, _, _ in c_arms]
ch_c = [stat("exp4_cedar", "256KB_64sec", a)["churn_mib"] for a, _, _ in c_arms]
bars = ax.bar(x_c, vals_c, width=0.52, color=[col for _, _, col in c_arms])
ax.set_yscale("log")
ax.set_ylim(8, 650)
ax.set_xticks(x_c)
ax.set_xticklabels([l for _, l, _ in c_arms], fontsize=7.5)
ax.set_ylabel("Per-Edit Decision Latency ($\\mu$s, log)")
for idx, (v, ch) in enumerate(zip(vals_c, ch_c)):
    ax.text(idx, v * 1.16, f"{v:.1f} $\\mu$s\n({ch:.1f} MiB churn)", ha="center", va="bottom", fontsize=6.8)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig5_cedar.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 7: Commonware QMDB + ProtoArc Structured State (64 Truly Distinct Records) ---
fig, ax = plt.subplots(figsize=(3.40, 1.92), dpi=300)
coords_q = ["11.2KiB", "34.8KiB", "65.1KiB"]
xs_q = [11.2, 34.8, 65.1]
for arm, label, col, mk, ls in [
    ("qmdb_var_prost", "QMDB variable::Db + Prost", C_RED, "o", "-"),
    ("qmdb_var_buffa", "QMDB variable::Db + Buffa", C_ORG, "D", "--"),
    ("qmdb_fixed_protoarc", "QMDB fixed::Db + ProtoArc", C_GRN, "^", "-"),
]:
    ys = [stat("exp5_qmdb_structured", c, arm)["us"] for c in coords_q]
    yerr = np.vstack([
        [stat("exp5_qmdb_structured", c, arm)["us_lo"] for c in coords_q],
        [stat("exp5_qmdb_structured", c, arm)["us_hi"] for c in coords_q],
    ])
    ax.errorbar(xs_q, ys, yerr=yerr, label=label, color=col, marker=mk, linestyle=ls, linewidth=1.8, markersize=4.5, capsize=2.0)

ax.set_xticks(xs_q)
ax.set_xticklabels(["11.2 KiB", "34.8 KiB", "65.1 KiB"])
ax.set_ylim(0, 960)
ax.set_xlabel("Distinct Record Wire Size (64 Records, 8 Edits/Blk)")
ax.set_ylabel("Block Commit Latency ($\\mu$s)")
ax.annotate(
    "4.5$\\times$ faster, 73$\\times$ less heap,\n20.4$\\times$ fewer bytes written",
    xy=(65.1, stat("exp5_qmdb_structured", "65.1KiB", "qmdb_fixed_protoarc")["us"]),
    xytext=(34, 245),
    fontsize=7.0,
    fontweight="bold",
    color=C_GRN,
    arrowprops=dict(arrowstyle="->", color=C_GRN, lw=1.0),
)
ax.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=7.0)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig6_qmdb.pdf", bbox_inches="tight")
plt.close(fig)

print("Generated 6 native 1-column PDF figures in", FIG_DIR.relative_to(PAPER_DIR))
