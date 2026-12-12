"""Scan the projects in bench/projects.txt at the exact commit I used and print a summary.

    python bench/run.py

Clones go to bench/repos/ (git-ignored). Nothing from the cloned projects is run.
"""
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent


def fetch(name, url, commit):
    dest = HERE / "repos" / name
    if not dest.exists():
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "fetch", "-q", "--depth", "1", url, commit], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"], check=True)
    return dest


for line in (HERE / "projects.txt").read_text().splitlines():
    if not line.strip() or line.startswith("#"):
        continue
    name, url, commit = line.split()
    out = subprocess.run([sys.executable, "-m", "pqready.cli", "scan", str(fetch(name, url, commit)), "--json"],
                         capture_output=True, text=True, check=True).stdout
    found = json.loads(out)["findings"]
    top = Counter(f["algorithm"] for f in found).most_common(4)
    print(f"{name:<18} {len(found):>4} findings   {', '.join(f'{a} {n}' for a, n in top)}")
