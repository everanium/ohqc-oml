#!/usr/bin/env python3
"""Runs the mathematical, cryptanalytic, algebraic, and statistical verification
suite for OHQC-OML (Origami-Cloaked Dual-Strand Code + Module-Lattice KEM).

Every check prints its deterministic verification report to stdout. With --record
(or when results/<suite>.txt is not yet present in full mode), the deterministic
output is written to analysis/results/<suite>.txt headed by the command line; in
default full mode when results/<suite>.txt already exists, output parity against
the recorded reference log is verified automatically. Temporary build or
bytecode directories under analysis/ are cleaned on exit.

    python3 analysis/run.py
    python3 analysis/run.py list
    python3 analysis/run.py <suite> [--quick] [--record]
    python3 analysis/run.py all [--quick] [--record]
    python3 analysis/run.py clean
"""

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BUILD = HERE / "build"
PYCACHE = HERE / "__pycache__"
RESULTS = HERE / "results"


def cleanup_build() -> None:
    """Safely remove temporary build and bytecode directories under analysis/."""
    here_resolved = HERE.resolve()
    for target_dir in (BUILD, PYCACHE):
        if target_dir.exists():
            resolved = target_dir.resolve()
            assert resolved.is_absolute(), f"refusing non-absolute cleanup path: {resolved}"
            resolved.relative_to(here_resolved)
            print(f"[cleanup] removing {resolved}", flush=True)
            for cur, dirs, files in os.walk(resolved, topdown=False, followlinks=False):
                cur_p = Path(cur).resolve()
                cur_p.relative_to(here_resolved)
                for fname in files:
                    fpath = cur_p / fname
                    fpath.resolve().relative_to(here_resolved)
                    fpath.unlink()
                for dname in dirs:
                    dpath = cur_p / dname
                    dpath.resolve().relative_to(here_resolved)
                    dpath.rmdir()
            resolved.rmdir()


def sh(cmd: list[str], out: list[str]) -> str:
    """Execute cmd from module root, stream and collect stdout, fail on non-zero exit."""
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    out.append(p.stdout)
    sys.stdout.write(p.stdout)
    sys.stdout.flush()
    if p.returncode != 0:
        sys.stderr.write(p.stderr)
        raise SystemExit(f"command failed ({p.returncode}): {' '.join(cmd)}")
    return p.stdout


def py_suite(script: str, quick: bool) -> list[str]:
    args = [sys.executable, "-B", str(HERE / script)]
    if quick:
        args.append("--quick")
    return args


CHECKS = {
    "qrom_combiner_bounds": (
        "qrom_combiner_bounds.py",
        "QROM IND-CCA2 dual-strand reductions, epistemic cloaking & uSVP/ISD survival (A)",
        "35 s",
        "3 s",
    ),
    "bimetric_nogo_saddle": (
        "bimetric_nogo_saddle.py",
        "single-equation omega-cancellation No-Go (< 5b), saddle point & ring inversions (B)",
        "3 s",
        "1 s",
    ),
    "dfr_isolation": (
        "dfr_isolation.py",
        "Model 2 OHQC & FIPS 203 ML-KEM standalone DFR, dual-FO isolation & QROM boosting (C)",
        "98 s",
        "3 s",
    ),
    "mlkem_ntt_bounds": (
        "mlkem_ntt_bounds.py",
        "Z_3329[X]/(X^256+1) NTT isomorphism, Seiler/Barrett int16 intervals & Compress_d (D)",
        "3 s",
        "1 s",
    ),
    "cloak_avalanche": (
        "cloak_avalanche.py",
        "Origami-512 cloaking balance, non-affinity, 1088/1568B SAC & paramID isolation (E)",
        "27 s",
        "2 s",
    ),
    "kat_consistency": (
        "kat_consistency.py",
        "independent pure-Python + Go FIPS 203 & OHQC-OML canonical KAT consistency (F)",
        "17 s",
        "3 s",
    ),
    "origami_reduced_round": (
        "origami_reduced_round.py",
        "reduced-round Origami-512 SAC/BIC, RX, boomerang, integrals & 16r Tropical DP (G)",
        "18 s",
        "6 s",
    ),
}


def _normalize_for_compare(text: str) -> str:
    lines = []
    for line in text.splitlines():
        if line.startswith("  Go module TestCanonicalKAT cross-check :"):
            continue
        lines.append(line)
    return "\n".join(lines)


def run_one(name: str, quick: bool, record: bool) -> None:
    script, desc, _, _ = CHECKS[name]
    header = f"# python3 analysis/run.py {name}{' --quick' if quick else ''}\n"
    print(f"== {name}: {desc}", flush=True)
    try:
        out: list[str] = []
        t0 = time.time()
        sh(py_suite(script, quick), out)
        elapsed = time.time() - t0
    finally:
        cleanup_build()

    full_text = header + "".join(out)
    RESULTS.mkdir(exist_ok=True)
    suffix = "_quick" if quick else ""
    target = RESULTS / f"{name}{suffix}.txt"

    if record or (not quick and not target.exists()):
        target.write_text(full_text, encoding="utf-8")
        print(f"== {name}: done in {elapsed:.1f} s (wrote results/{target.name})", flush=True)
    elif not quick and target.exists():
        expected = target.read_text(encoding="utf-8")
        if _normalize_for_compare(full_text) != _normalize_for_compare(expected):
            raise SystemExit(
                f"output drift against results/{target.name} (re-run with --record if intentional)"
            )
        print(f"== {name}: done in {elapsed:.1f} s (verified against results/{target.name})", flush=True)
    else:
        print(f"== {name}: done in {elapsed:.1f} s", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "suite",
        nargs="?",
        default="all",
        help="'list', 'all', 'clean', or a single suite name (default: 'all')",
    )
    ap.add_argument(
        "--quick",
        action="store_true",
        help="reduced sample counts and search grids for rapid verification (~20 s)",
    )
    ap.add_argument(
        "--record",
        action="store_true",
        help="write analysis/results/<suite>.txt (or <suite>_quick.txt with --quick)",
    )
    a = ap.parse_args()
    suite_key = a.suite[:-3] if a.suite.endswith(".py") else a.suite

    try:
        if suite_key == "list":
            for k, (_, d, full_t, quick_t) in CHECKS.items():
                print(f"{k:22s} {d}  [full: {full_t}; --quick: {quick_t}]")
        elif suite_key == "clean":
            cleanup_build()
        elif suite_key == "all":
            t_all = time.time()
            failed = []
            for k in CHECKS:
                try:
                    run_one(k, a.quick, a.record)
                except (SystemExit, subprocess.CalledProcessError) as e:
                    print(f"== {k}: FAILED ({e})", flush=True)
                    failed.append(k)
            if failed:
                raise SystemExit(f"failed suites: {', '.join(failed)}")
            print(f"== all {len(CHECKS)} suites passed in {time.time() - t_all:.1f} s", flush=True)
        elif suite_key in CHECKS:
            run_one(suite_key, a.quick, a.record)
        else:
            raise SystemExit(f"unknown suite {a.suite!r}; see 'list'")
    finally:
        cleanup_build()


if __name__ == "__main__":
    main()
