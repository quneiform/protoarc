#!/usr/bin/env python3
"""Exhaustively verify all ProtoArc 0.7.1 TLA+ models and negative bug controls via TLC."""

import argparse
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

POSITIVE_CASES = [
    ("ProtoArcCasArena (Exhaustive)", "ProtoArcCasArena", "ProtoArcCasArena_Exhaustive.cfg"),
    ("ProtoArcStorageLifecycle", "ProtoArcStorageLifecycle", "ProtoArcStorageLifecycle.cfg"),
    ("ProtoArcSealedWalPasg (0.7.1 PMWD + PASG v2)", "ProtoArcSealedWalPasg", "ProtoArcSealedWalPasg.cfg"),
    ("ProtoArcOrderedIndex", "ProtoArcOrderedIndex", "ProtoArcOrderedIndex.cfg"),
    ("ProtoArcMemoryBranch (PersistentMap + branch_head)", "ProtoArcMemoryBranch", "ProtoArcMemoryBranch.cfg"),
    ("ProtoArcRegionSingleflight (0.7.1 Cut-Pin + Singleflight)", "ProtoArcRegionSingleflight", "ProtoArcRegionSingleflight.cfg"),
]

NEGATIVE_CASES = [
    ("CasArena/BugColdChild", "ProtoArcCasArena", "ProtoArcCasArena_BugColdChild.cfg", "Invariant NoDanglingLiveClosure is violated"),
    ("CasArena/BugBaseGcRace", "ProtoArcCasArena", "ProtoArcCasArena_BugBaseGcRace.cfg", "Invariant NoDanglingLiveClosure is violated"),
    ("CasArena/BugZombieBasePin", "ProtoArcCasArena", "ProtoArcCasArena_BugZombieBasePin.cfg", "Invariant NoDanglingLiveClosure is violated"),
    ("StorageLifecycle/BugReadGuard", "ProtoArcStorageLifecycle", "ProtoArcStorageLifecycle_BugReadGuard.cfg", "Invariant NoUseAfterUnmap is violated"),
    ("StorageLifecycle/BugIdleSnap", "ProtoArcStorageLifecycle", "ProtoArcStorageLifecycle_BugIdleSnap.cfg", "Invariant SnapshotReachability is violated"),
    ("StorageLifecycle/BugVolatileOutbox", "ProtoArcStorageLifecycle", "ProtoArcStorageLifecycle_BugVolatileOutbox.cfg", "Invariant DurableOutboxReachability is violated"),
    ("SealedWalPasg/BugStalePasg", "ProtoArcSealedWalPasg", "ProtoArcSealedWalPasg_BugStalePasg.cfg", "Invariant RecoveryMatchesDurable is violated"),
    ("SealedWalPasg/BugPrematureUnlink", "ProtoArcSealedWalPasg", "ProtoArcSealedWalPasg_BugPrematureUnlink.cfg", "Invariant RecoveryMatchesDurable is violated"),
    ("SealedWalPasg/BugWalResurrect", "ProtoArcSealedWalPasg", "ProtoArcSealedWalPasg_BugWalResurrect.cfg", "Invariant NoZombieResurrection is violated"),
    ("SealedWalPasg/BugClearWalWithPmwd", "ProtoArcSealedWalPasg", "ProtoArcSealedWalPasg_BugClearWalWithPmwd.cfg", "Invariant RecoveryMatchesDurable is violated"),
    ("SealedWalPasg/BugDropPendingUnreclaimed", "ProtoArcSealedWalPasg", "ProtoArcSealedWalPasg_BugDropPendingUnreclaimed.cfg", "is violated"),
    ("OrderedIndex/BugNonAtomic", "ProtoArcOrderedIndex", "ProtoArcOrderedIndex_BugNonAtomic.cfg", "Invariant IndexMatchesCanonical is violated"),
    ("OrderedIndex/BugLiveRead", "ProtoArcOrderedIndex", "ProtoArcOrderedIndex_BugLiveRead.cfg", "Invariant SnapshotOrderedConsistency is violated"),
    ("MemoryBranch/BugEmptyForkSynced", "ProtoArcMemoryBranch", "ProtoArcMemoryBranch_BugEmptyForkSynced.cfg", "is violated"),
    ("MemoryBranch/BugBufferedBranchManifest", "ProtoArcMemoryBranch", "ProtoArcMemoryBranch_BugBufferedBranchManifest.cfg", "Invariant ChildInitialCutCrashSafe is violated"),
    ("MemoryBranch/BugOmitExplicitEdges", "ProtoArcMemoryBranch", "ProtoArcMemoryBranch_BugOmitExplicitEdges.cfg", "Invariant BranchIsolationAndClosure is violated"),
    ("RegionSingleflight/BugLruIgnoresCutPins", "ProtoArcRegionSingleflight", "ProtoArcRegionSingleflight_BugLruIgnoresCutPins.cfg", "Invariant PinSafety is violated"),
    ("RegionSingleflight/BugGuardNoWake", "ProtoArcRegionSingleflight", "ProtoArcRegionSingleflight_BugGuardNoWake.cfg", "Invariant NoStrandedWaiters is violated"),
]


def default_java() -> str:
    hb = Path("/opt/homebrew/opt/openjdk/bin/java")
    return os.getenv("JAVA", str(hb) if hb.exists() else "java")


def run_case(java: str, jar: Path, label: str, module: str, cfg_name: str, expected_err: str | None):
    with tempfile.TemporaryDirectory(prefix="protoarc-tla-") as tmp:
        work = Path(tmp)
        for f in HERE.glob("*.tla"):
            shutil.copy(f, work)
        shutil.copy(HERE / cfg_name, work / cfg_name)
        cmd = [
            java, "-XX:+UseParallelGC", "-Xmx4g",
            "-cp", str(jar), "tlc2.TLC",
            "-workers", "auto", "-deadlock", "-cleanup", "-noGenerateSpecTE",
            "-config", cfg_name, module,
        ]
        res = subprocess.run(cmd, cwd=work, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        out = res.stdout
        if expected_err is None:
            ok = res.returncode == 0 and "No error has been found" in out
        else:
            ok = res.returncode != 0 and expected_err in out
        if not ok:
            print(out)
            raise SystemExit(f"[FAIL] {label} (rc={res.returncode})")
        states = re.findall(r"([\d,]+) distinct states found", out)
        st_str = f" ({states[-1]} distinct states)" if states else ""
        status = "PASSED" if expected_err is None else "EXPECTED COUNTEREXAMPLE"
        print(f"[OK] {label}: {status}{st_str}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jar", type=Path, help="Path to tla2tools.jar (v1.8.0+)")
    args = parser.parse_args()
    jar = args.jar.resolve(strict=True)
    java = default_java()

    print(f"Running {len(POSITIVE_CASES)} positive TLA+ specifications and {len(NEGATIVE_CASES)} negative controls...")
    for label, mod, cfg in POSITIVE_CASES:
        run_case(java, jar, label, mod, cfg, None)
    for label, mod, cfg, err in NEGATIVE_CASES:
        run_case(java, jar, label, mod, cfg, err)
    print(f"\nAll {len(POSITIVE_CASES) + len(NEGATIVE_CASES)} TLC checks passed.")


if __name__ == "__main__":
    main()
