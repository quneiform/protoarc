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

# 1:1 native physical typography matching 10pt 2-column article (\columnwidth = 3.40in)
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 8.5,
    "axes.titlesize": 9.0,
    "axes.labelsize": 8.5,
    "legend.fontsize": 7.1,
    "xtick.labelsize": 7.6,
    "ytick.labelsize": 7.6,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.alpha": 0.25,
    "grid.linestyle": "--",
    "pdf.fonttype": 42,
})

files = sorted(glob.glob(str(DATA_DIR / "run-*.csv")))
assert len(files) == 5, f"Expected 5 process CSVs in {DATA_DIR}, found {len(files)}"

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
C_BLU = "#1f618d"
C_CYN = "#148f77"
C_GRN = "#229954"
C_GRY = "#566573"

# --- Figure 2: Retained Live Heap vs. Version Count (256 KB, V=1..256) ---
fig, ax = plt.subplots(figsize=(3.40, 1.80), dpi=300)
vs = [1, 4, 16, 64, 256]
for arm, label, col, mk, ls, lw in [
    ("buffa_clone", "Buffa / Root-COW", C_RED, "o", "-", 1.8),
    ("protoarc_sha256", "ProtoArc (Eager SHA-256)", C_BLU, "s", "--", 1.6),
    ("protoarc_deferred", "ProtoArc (Deferred)", C_CYN, "^", "-", 1.8),
    ("manual_arc_cow", "Manual Arc-COW (Unauth.)", C_GRY, "x", ":", 1.4),
]:
    ys = [stat("exp1b_versioned", f"256KB_V{v}", arm)["live_mib"] for v in vs]
    ax.plot(vs, ys, label=label, color=col, marker=mk, linestyle=ls, linewidth=lw, markersize=4.2)

ax.set_xscale("log", base=2)
ax.set_yscale("log")
ax.set_ylim(2e-4, 900)
ax.set_xticks(vs)
ax.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
ax.set_xlabel("Retained Versions $V$ (256 KB Record)")
ax.set_ylabel("Retained Heap (MiB, log)")
ax.annotate(
    "117$\\times$ less heap\n(67.3 MiB $\\to$ 591 KiB)",
    xy=(256, stat("exp1b_versioned", "256KB_V256", "protoarc_deferred")["live_mib"]),
    xytext=(19, 0.42),
    fontsize=6.9,
    fontweight="bold",
    color=C_CYN,
    arrowprops=dict(arrowstyle="->", color=C_CYN, lw=1.0),
)
ax.legend(loc="upper left", frameon=True, framealpha=0.95, fontsize=6.4, borderpad=0.35, labelspacing=0.28)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig1_versions.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 3: Uniform Random-Edit Birthday-Paradox Crossover (64 Sections, V=16) ---
fig, ax = plt.subplots(figsize=(3.40, 1.84), dpi=300)
ks = [1, 2, 4, 8, 16, 32, 48, 64]
for arm, label, col, mk, ls in [
    ("buffa_clone", "Buffa Clone", C_RED, "o", "-"),
    ("v1_deferred", "ProtoArc v1 (Inline, Def.)", C_ORG, "D", "--"),
    ("v2_deferred", "ProtoArc v2 (Radix16, Def.)", C_CYN, "^", "-"),
    ("v2_sha256", "ProtoArc v2 (SHA-256)", C_BLU, "s", "-"),
]:
    ys = [stat("exp1c_density", f"k{k:02d}_of_64", arm)["us"] for k in ks]
    yerr = np.vstack([
        [stat("exp1c_density", f"k{k:02d}_of_64", arm)["us_lo"] for k in ks],
        [stat("exp1c_density", f"k{k:02d}_of_64", arm)["us_hi"] for k in ks],
    ])
    ax.errorbar(ks, ys, yerr=yerr, label=label, color=col, marker=mk, linestyle=ls, linewidth=1.6, markersize=4.0, capsize=1.8)

ax.axvline(8, color="gray", linestyle=":", linewidth=1.0)
ax.text(8.4, 1.55, "$\\sqrt{N}=8$", fontsize=7.2, color="#555555")
ax.set_xscale("log", base=2)
ax.set_yscale("log")
ax.set_xticks([1, 2, 4, 8, 16, 32, 64])
ax.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
ax.set_xlabel("Uniform Random Edits per Version $k$ (of 64)")
ax.set_ylabel("Per-Version Latency ($\\mu$s, log)")
ax.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=6.7)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig2_random_crossover.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 4: 64 Speculative Branches (Scalar & Nested Section) ---
fig, ax = plt.subplots(figsize=(3.40, 1.78), dpi=300)
arms_s = [
    ("commit_0_of_64", "0/64\nHash"),
    ("commit_1_of_64", "1/64\nWin"),
    ("commit_8_of_64", "8/64\nHash"),
    ("commit_64_of_64", "64/64\nEager"),
    ("buffa_64_clones", "64 Buffa\nClones"),
]
x = np.arange(len(arms_s))
w = 0.36
sc_vals = [stat("exp2_speculative64", "scalar", a)["us"] for a, _ in arms_s]
ns_vals = [stat("exp2_speculative64", "nested_sec", a)["us"] for a, _ in arms_s]
ax.bar(x - w/2, sc_vals, width=w, color=C_CYN, label="Top-Level Scalar")
ax.bar(x + w/2, ns_vals, width=w, color=C_BLU, label="Nested Section")
ax.set_yscale("log")
ax.set_ylim(15, 1750)
ax.set_xticks(x)
ax.set_xticklabels([l for _, l in arms_s], fontsize=7.3)
ax.set_ylabel("Total Latency for 64 Forks ($\\mu$s, log)")
ax.annotate("12.1$\\times$", xy=(1 - w/2, sc_vals[1]), xytext=(1 - w/2, sc_vals[1] * 1.35), ha="center", fontsize=7.2, fontweight="bold", color=C_CYN)
ax.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=6.9)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig3_speculative64.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 5: Root-Inclusive Cold Read Amplification (256 KB, 100 Sections) ---
fig, ax = plt.subplots(figsize=(3.40, 1.78), dpi=300)
pcts = [1, 5, 10, 25, 50, 100]
base_amp = [stat("exp3_selective_cold", f"{p}pct", "buffa_view_redact")["fetch_b"] / stat("exp3_selective_cold", f"{p}pct", "buffa_view_redact")["out_b"] for p in pcts]
pa_amp = [stat("exp3_selective_cold", f"{p}pct", "protoarc_untrusted")["fetch_b"] / stat("exp3_selective_cold", f"{p}pct", "protoarc_untrusted")["out_b"] for p in pcts]
ax.plot(pcts, base_amp, label="Full Wire Fetch (Buffa)", color=C_RED, marker="o", linewidth=1.8, markersize=4.3)
ax.plot(pcts, pa_amp, label="ProtoArc Cold (Root-Inclusive)", color=C_BLU, marker="s", linewidth=1.8, markersize=4.3)
ax.axhline(1.0, color="gray", linestyle=":", linewidth=1.0, label="Ideal 1.0$\\times$")
ax.set_yscale("log")
ax.set_xlabel("Authorized Visible Fraction (%)")
ax.set_ylabel("Read Amp. (Fetched / Disclosed)")
ax.annotate(
    "37.8$\\times$ less traffic\n(6.8 vs. 255 KB)",
    xy=(1, pa_amp[0]),
    xytext=(18, 12),
    fontsize=7.2,
    fontweight="bold",
    color=C_BLU,
    arrowprops=dict(arrowstyle="->", color=C_BLU, lw=1.0),
)
ax.legend(loc="upper right", frameon=True, framealpha=0.92, fontsize=6.8)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig4_selective_cold.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 6: AWS Cedar 4.16.0 Speculative Enforcement (4 arms, Buffa + Overlay Control) ---
fig, ax = plt.subplots(figsize=(3.40, 1.78), dpi=300)
c_arms = [
    ("buffa_clone_full", "Buffa Clone\nFull Ent.", C_RED),
    ("buffa_clone_indexed", "Buffa Clone\nIdx+Min", C_ORG),
    ("protoarc_plus_cedar", "ProtoArc\nFork+Cedar", C_BLU),
    ("buffa_overlay_cedar", "Buffa\nOverlay*", C_GRY),
]
x_c = np.arange(len(c_arms))
vals_c = [stat("exp4_cedar", "256KB_64sec", a)["us"] for a, _, _ in c_arms]
ch_c = [stat("exp4_cedar", "256KB_64sec", a)["churn_mib"] for a, _, _ in c_arms]
ax.bar(x_c, vals_c, width=0.56, color=[col for _, _, col in c_arms])
ax.set_yscale("log")
ax.set_ylim(6, 780)
ax.set_xticks(x_c)
ax.set_xticklabels([l for _, l, _ in c_arms], fontsize=6.9)
ax.set_ylabel("Per-Edit Decision Latency ($\\mu$s, log)")
for idx, (v, ch) in enumerate(zip(vals_c, ch_c)):
    ax.text(idx, v * 1.15, f"{v:.1f} $\\mu$s\n({ch:.1f} MiB)", ha="center", va="bottom", fontsize=6.3)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig5_cedar.pdf", bbox_inches="tight")
plt.close(fig)

# --- Figure 7: Commonware QMDB + ProtoArc Structured State (64 Truly Distinct Records) ---
fig, ax = plt.subplots(figsize=(3.40, 1.78), dpi=300)
coords_q = ["11.2KiB", "34.8KiB", "65.1KiB"]
xs_q = [11.2, 34.8, 65.1]
for arm, label, col, mk, ls in [
    ("qmdb_var_buffa", "QMDB variable::Db + Buffa", C_RED, "o", "-"),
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
    "4.7$\\times$ faster*, 73$\\times$ less heap,\n20.4$\\times$ fewer bytes written",
    xy=(65.1, stat("exp5_qmdb_structured", "65.1KiB", "qmdb_fixed_protoarc")["us"]),
    xytext=(32, 240),
    fontsize=6.9,
    fontweight="bold",
    color=C_GRN,
    arrowprops=dict(arrowstyle="->", color=C_GRN, lw=1.0),
)
ax.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=6.9)
fig.tight_layout(pad=0.35)
fig.savefig(FIG_DIR / "fig6_qmdb.pdf", bbox_inches="tight")
plt.close(fig)

print("Generated 6 native 1-column PDF figures in", FIG_DIR.relative_to(PAPER_DIR))
