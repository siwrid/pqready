"""Rank findings with Mosca's theorem: you're at risk if x + y > z.

x = years the data must stay secret
y = years the migration will take
z = years until a quantum computer can break RSA/ECC

This works for encryption and key exchange, because someone can record the traffic today and
decrypt it later ("harvest now, decrypt later"). Signatures are different: you can't forge a
signature in the past, so for those only y and z matter.

The scores are 0-10 and made up by me. What matters is the order, not the exact number.
"""
from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field

from .models import Finding

# Paths that look like test code. Still listed, but production code comes first.
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|testdata|spec|fixtures)/|_test\.(go|py)$|(^|/)test_[^/]*\.py$"
                       r"|\.(test|tests|spec)\.[jt]sx?$|Tests?\.(java|kt)$")


@dataclass
class Settings:
    shelf_life_years: float = 10      # x
    migration_years: float = 5        # y
    crqc_year: int = 2035             # NIST plans to disallow RSA and ECC after 2035
    year: int = field(default_factory=lambda: dt.date.today().year)


SEVERITIES = [(8.0, "critical"), (6.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "info")]


def severity(score: float) -> str:
    return next(name for floor, name in SEVERITIES if score >= floor)


def _clamp(v: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, v))


def score(f: Finding, cfg: Settings) -> Finding:
    a = f.algorithm
    x, y, z = cfg.shelf_life_years, cfg.migration_years, cfg.crqc_year - cfg.year
    reasons: list[str] = []

    if a.classical == "broken":                       # MD5, SHA-1, DES...: broken already, quantum or not
        s = 9.0
        reasons.append(f"{a.name} is already broken today, no quantum computer needed.")
    elif a.quantum == "safe":
        s = 0.0
        reasons.append(f"{a.name} is quantum-safe. Listed for the inventory only.")
    elif a.quantum == "weakened":                     # Grover: AES-128 acts like 64 bits
        s = 2.5
        reasons.append(f"Grover's algorithm halves {a.name}'s key strength. Moving to 256-bit keys is easy.")
    elif a.use in ("key-establishment", "encryption"):
        margin = x + y - z
        s = _clamp(5.5 + 0.5 * margin, 3.0, 9.5)
        reasons.append(f"Mosca: x + y = {x:g} + {y:g} = {x + y:g} years vs z = {z} years "
                       f"({'already at risk' if margin > 0 else 'not at risk yet'}).")
    else:                                             # signatures
        margin = y - z
        s = _clamp(4.5 + 0.5 * margin, 2.5, 8.5)
        reasons.append(f"Signature: only y = {y:g} vs z = {z} matters, old signatures can't be forged later.")

    if s > 0 and f.scanner in ("tls", "ssh"):
        s += 1.0
        reasons.append("Live server: anyone on the network path can record the traffic.")
    if s > 0 and f.scanner == "source" and TEST_PATH.search(f.location):
        s -= 2.0
        reasons.append("Test code: fix production code first.")

    f.priority = round(_clamp(s, 0.0, 10.0), 1)
    f.severity = severity(f.priority)
    f.reasons = reasons
    return f


def score_all(findings: list[Finding], cfg: Settings) -> list[Finding]:
    for f in findings:
        score(f, cfg)
    return sorted(findings, key=lambda f: (-f.priority, f.location, f.line))


def summary(findings: list[Finding]) -> dict:
    safe = sum(1 for f in findings if f.algorithm.quantum == "safe" and f.algorithm.classical == "ok")
    counts = {name: 0 for _, name in SEVERITIES}
    for f in findings:
        counts[f.severity] += 1
    return {"total": len(findings), "quantum_safe": safe,
            "percent_safe": round(100 * safe / len(findings)) if findings else 100, "by_severity": counts}
