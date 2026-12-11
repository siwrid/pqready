"""Rerun the benchmark: clone each project at its pinned commit, scan it, and count.

    python bench/run.py

Clones go to bench/repos/ (git-ignored). Prints findings per project and precision
using bench/false_positives.txt. Nothing from the cloned projects is executed.
"""
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
REPOS = HERE / "repos"


def projects():
    for line in (HERE / "projects.txt").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            yield line.split()


def fetch(name, url, commit):
    dest = REPOS / name
    if not dest.exists():
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "fetch", "-q", "--depth", "1", url, commit], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"], check=True)
    return dest


def main():
    wrong = {tuple(l.split()[:3]) for l in (HERE / "false_positives.txt").read_text().splitlines()
             if l.strip() and not l.startswith("#")}
    totals = Counter()
    print(f"{'project':<18} {'set':<9} {'findings':>8} {'wrong':>6} {'precision':>9}  top algorithms")
    for name, kind, url, commit in projects():
        out = subprocess.run([sys.executable, "-m", "pqready.cli", "scan", str(fetch(name, url, commit)), "--json"],
                             capture_output=True, text=True, check=True).stdout
        found = json.loads(out)["findings"]
        bad = sum((name, f"{f['location']}:{f['line']}", f["algorithm"]) in wrong for f in found)
        algs = Counter(f["algorithm"] for f in found).most_common(3)
        totals[kind, "n"] += len(found)
        totals[kind, "bad"] += bad
        prec = 100 * (len(found) - bad) / len(found) if found else 100
        print(f"{name:<18} {kind:<9} {len(found):>8} {bad:>6} {prec:>8.0f}%  {', '.join(f'{a} {c}' for a, c in algs)}")
    for kind in dict.fromkeys(k for k, _ in totals):
        n, bad = totals[kind, "n"], totals[kind, "bad"]
        print(f"{kind}: {n} findings, {bad} wrong, precision {100 * (n - bad) / n:.0f}%")


if __name__ == "__main__":
    main()
